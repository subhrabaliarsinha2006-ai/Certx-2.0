
from statistics import median


TLS_VERSION_RANKS = {
    "TLSv1": 1,
    "TLSv1.0": 1,
    "TLSv1.1": 2,
    "TLSv1.2": 3,
    "TLSv1.3": 4,
}

MIN_LATENCY_HISTORY = 5
LATENCY_ANOMALY_Z_SCORE = 3.5
LATENCY_MINIMUM_INCREASE_RATIO = 1.5
LATENCY_MINIMUM_INCREASE_MS = 50.0


def get_certificate(scan):
    return scan.get("certificate", {}) or {}


def get_tls(scan):
    return scan.get("tls", {}) or {}


def get_san_entries(certificate):
    san = certificate.get("subject_alternative_names", {}) or {}

    dns_names = set(san.get("dns_names", []) or [])
    ip_addresses = set(san.get("ip_addresses", []) or [])

    return dns_names, ip_addresses


def create_finding(issue, severity, recommendation):
    return {
        "issue": issue,
        "severity": severity,
        "recommendation": recommendation,
    }


def detect_certificate_changes(current_scan, previous_scan):
    findings = []

    current_certificate = get_certificate(current_scan)
    previous_certificate = get_certificate(previous_scan)

    current_fingerprint = current_certificate.get(
        "fingerprint_sha256"
    )
    previous_fingerprint = previous_certificate.get(
        "fingerprint_sha256"
    )

    if (
        current_fingerprint
        and previous_fingerprint
        and current_fingerprint != previous_fingerprint
    ):
        findings.append(
            create_finding(
                "Certificate fingerprint changed",
                "MEDIUM",
                "Verify that the certificate replacement was an "
                "authorized renewal or infrastructure change.",
            )
        )

    current_issuer = current_certificate.get("issuer")
    previous_issuer = previous_certificate.get("issuer")

    if (
        current_issuer
        and previous_issuer
        and current_issuer != previous_issuer
    ):
        findings.append(
            create_finding(
                "Certificate issuer changed",
                "MEDIUM",
                "Verify the new certificate authority and confirm "
                "that the issuer change was authorized.",
            )
        )

    current_dns, current_ips = get_san_entries(current_certificate)
    previous_dns, previous_ips = get_san_entries(previous_certificate)

    added_dns = sorted(current_dns - previous_dns)
    removed_dns = sorted(previous_dns - current_dns)

    added_ips = sorted(current_ips - previous_ips)
    removed_ips = sorted(previous_ips - current_ips)

    if added_dns or removed_dns or added_ips or removed_ips:
        changes = []

        if added_dns:
            changes.append(
                "Added DNS names: " + ", ".join(added_dns)
            )

        if removed_dns:
            changes.append(
                "Removed DNS names: " + ", ".join(removed_dns)
            )

        if added_ips:
            changes.append(
                "Added IP addresses: " + ", ".join(added_ips)
            )

        if removed_ips:
            changes.append(
                "Removed IP addresses: " + ", ".join(removed_ips)
            )

        findings.append(
            create_finding(
                "Certificate SAN entries changed",
                "MEDIUM",
                "Review these SAN changes and confirm that the "
                "certificate still covers only authorized endpoints. "
                + "; ".join(changes),
            )
        )

    return findings


def detect_tls_protocol_change(current_scan, previous_scan):
    current_protocol = get_tls(current_scan).get("protocol")
    previous_protocol = get_tls(previous_scan).get("protocol")

    if not current_protocol or not previous_protocol:
        return []

    current_rank = TLS_VERSION_RANKS.get(current_protocol)
    previous_rank = TLS_VERSION_RANKS.get(previous_protocol)

    if current_rank is None or previous_rank is None:
        return []

    if current_rank >= previous_rank:
        return []

    severity = (
        "HIGH"
        if current_protocol in ("TLSv1", "TLSv1.0", "TLSv1.1")
        else "MEDIUM"
    )

    return [
        create_finding(
            "TLS protocol downgrade detected",
            severity,
            "Investigate the protocol downgrade and verify that "
            "the endpoint enforces the intended TLS configuration. "
            f"Previous protocol: {previous_protocol}; "
            f"current protocol: {current_protocol}.",
        )
    ]


def detect_cipher_change(current_scan, previous_scan):
    current_cipher = get_tls(current_scan).get("cipher")
    previous_cipher = get_tls(previous_scan).get("cipher")

    if (
        current_cipher
        and previous_cipher
        and current_cipher != previous_cipher
    ):
        return [
            create_finding(
                "TLS cipher changed",
                "MEDIUM",
                "Review the cipher-suite change and verify that "
                "the new configuration uses approved cryptographic "
                "algorithms.",
            )
        ]

    return []


def detect_handshake_latency_anomaly(current_scan, previous_scans):
    current_latency = get_tls(current_scan).get(
        "handshake_latency_ms"
    )

    if not isinstance(current_latency, (int, float)):
        return []

    if current_latency <= 0:
        return []

    historical_latencies = []

    for scan in previous_scans:
        latency = get_tls(scan).get("handshake_latency_ms")

        if (
            isinstance(latency, (int, float))
            and latency > 0
        ):
            historical_latencies.append(float(latency))

    if len(historical_latencies) < MIN_LATENCY_HISTORY:
        return []

    baseline = median(historical_latencies)

    if baseline <= 0:
        return []

    mad = median(
        [abs(value - baseline) for value in historical_latencies]
    )

    current_latency = float(current_latency)

    minimum_increase = max(
        baseline * (LATENCY_MINIMUM_INCREASE_RATIO - 1),
        LATENCY_MINIMUM_INCREASE_MS,
    )

    if current_latency - baseline < minimum_increase:
        return []

    if mad == 0:
        is_anomaly = (
            current_latency - baseline
            >= LATENCY_MINIMUM_INCREASE_MS
            and current_latency
            >= baseline * LATENCY_MINIMUM_INCREASE_RATIO
        )
    else:
        modified_z_score = (
            0.6745 * (current_latency - baseline) / mad
        )

        is_anomaly = (
            modified_z_score > LATENCY_ANOMALY_Z_SCORE
            and current_latency
            >= baseline * LATENCY_MINIMUM_INCREASE_RATIO
        )

    if not is_anomaly:
        return []

    return [
        create_finding(
            "TLS handshake latency anomaly",
            "MEDIUM",
            "Investigate the unusually high TLS handshake latency. "
            f"Historical median: {baseline:.2f} ms; "
            f"current latency: {current_latency:.2f} ms.",
        )
    ]


def detect_tls_anomalies(current_scan, previous_scans):
    """
    Compare the current TLS scan with previous successful scans.

    previous_scans must be ordered newest first.
    The first previous scan is used for configuration comparisons.
    At least five valid historical latency measurements are required
    before latency anomaly detection is performed.
    """

    if not isinstance(current_scan, dict):
        raise TypeError("current_scan must be a dictionary.")

    if not isinstance(previous_scans, list):
        raise TypeError("previous_scans must be a list.")

    if not previous_scans:
        return []

    previous_scan = previous_scans[0]

    if not isinstance(previous_scan, dict):
        return []

    findings = []

    findings.extend(
        detect_certificate_changes(
            current_scan,
            previous_scan,
        )
    )

    findings.extend(
        detect_tls_protocol_change(
            current_scan,
            previous_scan,
        )
    )

    findings.extend(
        detect_cipher_change(
            current_scan,
            previous_scan,
        )
    )

    findings.extend(
        detect_handshake_latency_anomaly(
            current_scan,
            previous_scans,
        )
    )

    return findings
