
from datetime import datetime, timezone, timedelta

import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from certx.database.database import Base
from certx.models.monitored_domain import MonitoredDomain
from certx.models.scan_history import ScanHistory
from certx.models.alert import Alert

import certx.services.monitoring_service as monitoring_service

@pytest.fixture
def monitoring_db(tmp_path):

    database_path = tmp_path / "monitoring_anomaly_test.db"

    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False}
    )

    Base.metadata.create_all(bind=engine)

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine
    )

    db = TestSessionLocal()

    try:
        yield db
    finally:
        db.close()
        engine.dispose()

def make_scan(fingerprint, protocol):

    return {
        "scan_status": "SUCCESS",
        "certificate": {
            "fingerprint_sha256": fingerprint,
            "issuer": "CertX Test CA",
            "subject_alternative_names": {
                "dns_names": ["example.com"],
                "ip_addresses": []
            }
        },
        "tls": {
            "protocol": protocol,
            "cipher": "TLS_AES_256_GCM_SHA384",
            "handshake_latency_ms": 20.0
        }
    }

def make_assessment():

    return {
        "security_score": 100,
        "risk_level": "LOW",
        "findings": []
    }

def create_domain(db):

    domain = MonitoredDomain(
        hostname="example.com",
        port=443,
        interval_minutes=60,
        is_active=True
    )

    db.add(domain)
    db.commit()
    db.refresh(domain)

    return domain

def insert_previous_scan(db, scan_result):

    history = ScanHistory(
        hostname="example.com",
        port=443,
        security_score=100,
        risk_level="LOW",
        scan_status="SUCCESS",
        scan_result=scan_result,
        scanned_at=datetime.now(timezone.utc) - timedelta(minutes=5)
    )

    db.add(history)
    db.commit()

    return history

def configure_mock_scanner(monkeypatch, current_scan):

    monkeypatch.setattr(
        monitoring_service,
        "scan_certificate",
        lambda hostname, port, **kwargs: current_scan.copy()
    )

    monkeypatch.setattr(
        monitoring_service,
        "assess_certificate",
        lambda result: make_assessment()
    )

def test_first_direct_scan_has_no_anomalies(
    monitoring_db,
    monkeypatch
):

    domain = create_domain(monitoring_db)

    configure_mock_scanner(
        monkeypatch,
        make_scan("fingerprint-A", "TLSv1.3")
    )

    result = monitoring_service.monitor_domain(
        monitoring_db,
        domain
    )

    assert result["status"] == "SUCCESS"
    assert result["anomalies_detected"] == 0
    assert result["alerts_created"] == 0

    history = (
        monitoring_db.query(ScanHistory)
        .filter_by(hostname="example.com")
        .one()
    )

    assert history.scan_result["anomaly_findings"] == []

    assert monitoring_db.query(Alert).count() == 0

def test_direct_scan_detects_fingerprint_change(
    monitoring_db,
    monkeypatch
):

    domain = create_domain(monitoring_db)

    insert_previous_scan(
        monitoring_db,
        make_scan("fingerprint-A", "TLSv1.3")
    )

    configure_mock_scanner(
        monkeypatch,
        make_scan("fingerprint-B", "TLSv1.3")
    )

    result = monitoring_service.monitor_domain(
        monitoring_db,
        domain
    )

    assert result["status"] == "SUCCESS"
    assert result["anomalies_detected"] == 1
    assert result["alerts_created"] == 1

    history = (
        monitoring_db.query(ScanHistory)
        .filter_by(hostname="example.com")
        .order_by(ScanHistory.id.desc())
        .first()
    )

    findings = history.scan_result["anomaly_findings"]

    assert findings[0]["issue"] == "Certificate fingerprint changed"

    alert = monitoring_db.query(Alert).one()

    assert alert.issue == "Certificate fingerprint changed"
    assert alert.severity == "MEDIUM"
    assert alert.status == "ACTIVE"

def test_direct_scan_detects_tls_protocol_downgrade(
    monitoring_db,
    monkeypatch
):

    domain = create_domain(monitoring_db)

    insert_previous_scan(
        monitoring_db,
        make_scan("fingerprint-A", "TLSv1.3")
    )

    configure_mock_scanner(
        monkeypatch,
        make_scan("fingerprint-A", "TLSv1.1")
    )

    result = monitoring_service.monitor_domain(
        monitoring_db,
        domain
    )

    assert result["status"] == "SUCCESS"
    assert result["anomalies_detected"] == 1
    assert result["alerts_created"] == 1

    alert = monitoring_db.query(Alert).one()

    assert alert.issue == "TLS protocol downgrade detected"
    assert alert.severity == "HIGH"
    assert alert.status == "ACTIVE"
