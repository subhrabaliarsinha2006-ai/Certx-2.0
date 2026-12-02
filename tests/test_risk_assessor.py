
from certx.security.risk_assessor import assess_certificate


def create_certificate(
    days_remaining=74,
    protocol="TLSv1.3",
    algorithm="RSA",
    key_size=2048,
    certificate_verified=True,
    hostname_verified=True
):
    return {
        "hostname": "example.com",
        "certificate": {
            "days_remaining": days_remaining
        },
        "tls": {
            "protocol": protocol,
            "certificate_verified": certificate_verified,
            "hostname_verified": hostname_verified
        },
        "public_key": {
            "algorithm": algorithm,
            "key_size": key_size
        }
    }


def test_healthy_certificate():
    result = assess_certificate(create_certificate())

    assert result["security_score"] == 100
    assert result["risk_level"] == "LOW"
    assert result["total_findings"] == 0


def test_expired_certificate():
    result = assess_certificate(
        create_certificate(days_remaining=-5)
    )

    assert result["security_score"] == 40
    assert result["risk_level"] == "CRITICAL"
    assert result["total_findings"] == 1


def test_certificate_expiring_soon():
    result = assess_certificate(
        create_certificate(days_remaining=10)
    )

    assert result["security_score"] == 60
    assert result["risk_level"] == "HIGH"
    assert result["total_findings"] == 1


def test_weak_tls_protocol():
    result = assess_certificate(
        create_certificate(protocol="TLSv1.0")
    )

    assert result["security_score"] == 70
    assert result["risk_level"] == "MEDIUM"
    assert result["total_findings"] == 1


def test_weak_rsa_key():
    result = assess_certificate(
        create_certificate(key_size=1024)
    )

    assert result["security_score"] == 70
    assert result["risk_level"] == "MEDIUM"
    assert result["total_findings"] == 1


def test_hostname_verification_failure():
    result = assess_certificate(
        create_certificate(hostname_verified=False)
    )

    assert result["security_score"] == 60
    assert result["risk_level"] == "CRITICAL"
    assert result["total_findings"] == 1
