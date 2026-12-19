
from fastapi.testclient import TestClient

from certx.main import app
from certx.api.routes import scan


client = TestClient(app)


def mock_scan_certificate(hostname, port=443, **kwargs):
    return {
        "hostname": hostname,
        "port": port,
        "certificate": {
            "subject": "CN=example.com",
            "issuer": "CN=Test CA",
            "days_remaining": 74,
            "expires_at": "2027-02-14T00:00:00+00:00"
        },
        "tls": {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "certificate_verified": True,
            "hostname_verified": True
        },
        "public_key": {
            "algorithm": "RSA",
            "key_size": 2048
        },
        "scan_status": "SUCCESS",
        "scanned_at": "2026-12-02T00:00:00+00:00"
    }


def test_home_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["project"] == "CertX"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_scan_endpoint(monkeypatch):
    monkeypatch.setattr(
        scan,
        "scan_certificate",
        mock_scan_certificate
    )

    response = client.post(
        "/scan/",
        json={"hostname": "example.com"}
    )

    assert response.status_code == 200
    assert response.json()["hostname"] == "example.com"
    assert response.json()["security_assessment"]["security_score"] == 100
    assert "scan_id" in response.json()


def test_scan_history_endpoint():
    response = client.get("/scan/history")

    assert response.status_code == 200
    assert "history" in response.json()


def test_scan_by_id_endpoint(monkeypatch):
    # Mock the real TLS scanner.
    monkeypatch.setattr(
        scan,
        "scan_certificate",
        mock_scan_certificate
    )

    # Create a scan in this test's own database.
    scan_response = client.post(
        "/scan/",
        json={"hostname": "example.com"}
    )

    assert scan_response.status_code == 200

    scan_id = scan_response.json()["scan_id"]

    # Retrieve the scan using its ID.
    response = client.get(
        "/scan/history/" + str(scan_id)
    )

    assert response.status_code == 200
    assert response.json()["scan_id"] == scan_id


def test_expiring_certificates_endpoint():
    response = client.get("/scan/expiring?days=30")

    assert response.status_code == 200
    assert "certificates" in response.json()


def test_invalid_hostname():
    response = client.post(
        "/scan/",
        json={"hostname": "https://example.com"}
    )

    assert response.status_code == 400


def test_invalid_expiry_window():
    response = client.get("/scan/expiring?days=500")

    assert response.status_code == 400
