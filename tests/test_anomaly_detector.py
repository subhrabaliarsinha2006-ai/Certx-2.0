
import pytest

from certx.security.anomaly_detector import detect_tls_anomalies


def make_scan(
    fingerprint="fingerprint-a",
    issuer="Example CA",
    dns_names=None,
    ip_addresses=None,
    protocol="TLSv1.3",
    cipher="TLS_AES_256_GCM_SHA384",
    latency=100.0,
):
    if dns_names is None:
        dns_names = ["example.com"]

    if ip_addresses is None:
        ip_addresses = []

    return {
        "scan_status": "SUCCESS",
        "certificate": {
            "fingerprint_sha256": fingerprint,
            "issuer": issuer,
            "subject_alternative_names": {
                "extension_present": True,
                "dns_names": dns_names,
                "ip_addresses": ip_addresses,
            },
        },
        "tls": {
            "protocol": protocol,
            "cipher": cipher,
            "handshake_latency_ms": latency,
        },
    }


def get_issues(findings):
    return [finding["issue"] for finding in findings]


def test_first_scan_has_no_anomaly_baseline():
    current = make_scan()

    findings = detect_tls_anomalies(current, [])

    assert findings == []


def test_certificate_fingerprint_change():
    previous = make_scan(fingerprint="old-fingerprint")
    current = make_scan(fingerprint="new-fingerprint")

    findings = detect_tls_anomalies(current, [previous])

    assert "Certificate fingerprint changed" in get_issues(findings)


def test_certificate_issuer_change():
    previous = make_scan(issuer="Old CA")
    current = make_scan(issuer="New CA")

    findings = detect_tls_anomalies(current, [previous])

    assert "Certificate issuer changed" in get_issues(findings)


def test_san_changes_are_detected():
    previous = make_scan(
        dns_names=["example.com"],
    )

    current = make_scan(
        dns_names=["example.com", "api.example.com"],
    )

    findings = detect_tls_anomalies(current, [previous])

    assert "Certificate SAN entries changed" in get_issues(findings)


def test_tls_protocol_downgrade_is_detected():
    previous = make_scan(protocol="TLSv1.3")
    current = make_scan(protocol="TLSv1.1")

    findings = detect_tls_anomalies(current, [previous])

    downgrade = [
        item for item in findings
        if item["issue"] == "TLS protocol downgrade detected"
    ]

    assert len(downgrade) == 1
    assert downgrade[0]["severity"] == "HIGH"


def test_tls_protocol_upgrade_is_not_an_anomaly():
    previous = make_scan(protocol="TLSv1.2")
    current = make_scan(protocol="TLSv1.3")

    findings = detect_tls_anomalies(current, [previous])

    assert "TLS protocol downgrade detected" not in get_issues(findings)


def test_cipher_change_is_detected():
    previous = make_scan(cipher="OLD_CIPHER")
    current = make_scan(cipher="NEW_CIPHER")

    findings = detect_tls_anomalies(current, [previous])

    assert "TLS cipher changed" in get_issues(findings)


def test_latency_anomaly_requires_five_historical_observations():
    previous_scans = [
        make_scan(latency=100.0),
        make_scan(latency=101.0),
        make_scan(latency=99.0),
        make_scan(latency=100.0),
    ]

    current = make_scan(latency=300.0)

    findings = detect_tls_anomalies(current, previous_scans)

    assert (
        "TLS handshake latency anomaly"
        not in get_issues(findings)
    )


def test_high_latency_anomaly_is_detected():
    previous_scans = [
        make_scan(latency=100.0),
        make_scan(latency=101.0),
        make_scan(latency=99.0),
        make_scan(latency=100.0),
        make_scan(latency=102.0),
    ]

    current = make_scan(latency=300.0)

    findings = detect_tls_anomalies(current, previous_scans)

    assert (
        "TLS handshake latency anomaly"
        in get_issues(findings)
    )


def test_normal_latency_variation_is_not_an_anomaly():
    previous_scans = [
        make_scan(latency=100.0),
        make_scan(latency=101.0),
        make_scan(latency=99.0),
        make_scan(latency=100.0),
        make_scan(latency=102.0),
    ]

    current = make_scan(latency=110.0)

    findings = detect_tls_anomalies(current, previous_scans)

    assert (
        "TLS handshake latency anomaly"
        not in get_issues(findings)
    )


def test_invalid_current_scan_type_is_rejected():
    with pytest.raises(TypeError):
        detect_tls_anomalies("invalid", [])


def test_invalid_previous_scans_type_is_rejected():
    with pytest.raises(TypeError):
        detect_tls_anomalies(make_scan(), None)
