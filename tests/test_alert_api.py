from fastapi.testclient import TestClient

from certx.main import app
from certx.database.database import get_db
from certx.models.alert import Alert

client = TestClient(app)


def create_alert(
    hostname="smtp.example.com",
    port=587,
    connection_mode="STARTTLS",
    starttls_protocol="SMTP",
    ca_bundle_id="INTERNAL",
    severity="HIGH",
    issue="Certificate expires soon",
    status="ACTIVE"
):
    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)

    try:
        alert = Alert(
            hostname=hostname,
            port=port,
            connection_mode=connection_mode,
            starttls_protocol=starttls_protocol,
            ca_bundle_id=ca_bundle_id,
            severity=severity,
            issue=issue,
            recommendation="Renew the certificate.",
            status=status
        )

        db.add(alert)
        db.commit()
        db.refresh(alert)

        return alert.id

    finally:
        db_generator.close()


def test_list_alerts_includes_tls_configuration():
    alert_id = create_alert()

    response = client.get("/alerts/")

    assert response.status_code == 200

    data = response.json()
    assert data["total_alerts_returned"] == 1

    alert = data["alerts"][0]

    assert alert["alert_id"] == alert_id
    assert alert["hostname"] == "smtp.example.com"
    assert alert["port"] == 587
    assert alert["connection_mode"] == "STARTTLS"
    assert alert["starttls_protocol"] == "SMTP"
    assert alert["ca_bundle_id"] == "INTERNAL"


def test_alert_filter_by_status():
    create_alert(status="ACTIVE")
    create_alert(
        hostname="mail.example.com",
        status="ACKNOWLEDGED"
    )

    response = client.get("/alerts/?status=ACKNOWLEDGED")

    assert response.status_code == 200
    assert response.json()["total_alerts_returned"] == 1
    assert response.json()["alerts"][0]["status"] == "ACKNOWLEDGED"


def test_alert_filter_by_severity():
    create_alert(severity="HIGH")
    create_alert(
        hostname="mail.example.com",
        severity="CRITICAL"
    )

    response = client.get("/alerts/?severity=CRITICAL")

    assert response.status_code == 200
    assert response.json()["total_alerts_returned"] == 1
    assert response.json()["alerts"][0]["severity"] == "CRITICAL"


def test_invalid_alert_status_filter():
    response = client.get("/alerts/?status=INVALID")

    assert response.status_code == 400


def test_invalid_alert_severity_filter():
    response = client.get("/alerts/?severity=INVALID")

    assert response.status_code == 400


def test_acknowledge_alert_returns_tls_configuration():
    alert_id = create_alert()

    response = client.patch(
        f"/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "ACKNOWLEDGED"
    assert data["connection_mode"] == "STARTTLS"
    assert data["starttls_protocol"] == "SMTP"
    assert data["ca_bundle_id"] == "INTERNAL"
    assert data["acknowledged_at"] is not None


def test_repeated_acknowledgement_is_idempotent():
    alert_id = create_alert()

    first = client.patch(
        f"/alerts/{alert_id}/acknowledge"
    )
    second = client.patch(
        f"/alerts/{alert_id}/acknowledge"
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["status"] == "ACKNOWLEDGED"
    assert second.json()["connection_mode"] == "STARTTLS"


def test_resolve_alert_returns_tls_configuration():
    alert_id = create_alert()

    response = client.patch(
        f"/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "RESOLVED"
    assert data["connection_mode"] == "STARTTLS"
    assert data["starttls_protocol"] == "SMTP"
    assert data["ca_bundle_id"] == "INTERNAL"
    assert data["resolved_at"] is not None


def test_repeated_resolution_is_idempotent():
    alert_id = create_alert()

    first = client.patch(
        f"/alerts/{alert_id}/resolve"
    )
    second = client.patch(
        f"/alerts/{alert_id}/resolve"
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["status"] == "RESOLVED"
    assert second.json()["connection_mode"] == "STARTTLS"


def test_cannot_acknowledge_resolved_alert():
    alert_id = create_alert(status="RESOLVED")

    response = client.patch(
        f"/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 400


def test_acknowledge_missing_alert():
    response = client.patch("/alerts/99999/acknowledge")

    assert response.status_code == 404


def test_resolve_missing_alert():
    response = client.patch("/alerts/99999/resolve")

    assert response.status_code == 404
