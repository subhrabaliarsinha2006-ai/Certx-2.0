
def assess_certificate(scan_result):

    certificate = scan_result.get("certificate", {})
    tls = scan_result.get("tls", {})
    public_key = scan_result.get("public_key", {})

    score = 100
    findings = []

    # 1. Certificate expiration assessment

    days_remaining = certificate.get("days_remaining")

    if days_remaining is None:
        score -= 10
        findings.append({
            "issue": "Certificate expiry information unavailable",
            "severity": "MEDIUM",
            "recommendation": "Verify certificate validity dates."
        })

    elif days_remaining < 0:
        score -= 60
        findings.append({
            "issue": "Certificate has expired",
            "severity": "CRITICAL",
            "recommendation": "Renew the certificate immediately."
        })

    elif days_remaining <= 15:
        score -= 40
        findings.append({
            "issue": "Certificate is expiring soon",
            "severity": "HIGH",
            "recommendation": "Renew the certificate within 15 days."
        })

    elif days_remaining <= 30:
        score -= 20
        findings.append({
            "issue": "Certificate expiry approaching",
            "severity": "MEDIUM",
            "recommendation": "Schedule certificate renewal."
        })

    # 2. TLS protocol assessment

    protocol = tls.get("protocol")

    if protocol in ("TLSv1.0", "TLSv1.1"):
        score -= 30
        findings.append({
            "issue": "Outdated TLS protocol detected",
            "severity": "HIGH",
            "recommendation": "Upgrade to TLS 1.2 or TLS 1.3."
        })

    elif protocol not in ("TLSv1.2", "TLSv1.3"):
        score -= 15
        findings.append({
            "issue": "TLS protocol could not be verified",
            "severity": "MEDIUM",
            "recommendation": "Verify the negotiated TLS protocol."
        })

    # 3. Public key assessment

    algorithm = public_key.get("algorithm")
    key_size = public_key.get("key_size")

    if algorithm == "RSA" and key_size is not None:
        if key_size < 2048:
            score -= 30
            findings.append({
                "issue": "Weak RSA public key",
                "severity": "HIGH",
                "recommendation": "Use an RSA key of at least 2048 bits."
            })

    elif algorithm == "ECC" and key_size is not None:
        if key_size < 256:
            score -= 20
            findings.append({
                "issue": "Weak elliptic curve key",
                "severity": "HIGH",
                "recommendation": "Use a supported curve with at least 256-bit strength."
            })

    elif algorithm == "DSA":
        score -= 30
        findings.append({
            "issue": "DSA public key detected",
            "severity": "HIGH",
            "recommendation": "Consider migrating to RSA or ECC."
        })

    else:
        score -= 10
        findings.append({
            "issue": "Public key strength could not be fully assessed",
            "severity": "MEDIUM",
            "recommendation": "Verify the public key algorithm and key size."
        })

    # 4. Certificate verification

    if not tls.get("certificate_verified", False):
        score -= 40
        findings.append({
            "issue": "Certificate verification failed",
            "severity": "CRITICAL",
            "recommendation": "Investigate the certificate chain and trust configuration."
        })

    if not tls.get("hostname_verified", False):
        score -= 40
        findings.append({
            "issue": "Hostname verification failed",
            "severity": "CRITICAL",
            "recommendation": "Use a certificate valid for the requested hostname."
        })

    # 5. Calculate final score

    score = max(0, min(100, score))

    # 6. Determine overall risk level

    has_critical_finding = any(
        finding["severity"] == "CRITICAL"
        for finding in findings
    )

    if has_critical_finding:
        risk_level = "CRITICAL"
    elif score >= 85:
        risk_level = "LOW"
    elif score >= 65:
        risk_level = "MEDIUM"
    elif score >= 40:
        risk_level = "HIGH"
    else:
        risk_level = "CRITICAL"

    return {
        "hostname": scan_result.get("hostname"),
        "security_score": score,
        "risk_level": risk_level,
        "total_findings": len(findings),
        "findings": findings,
        "assessment_status": "COMPLETED"
    }
