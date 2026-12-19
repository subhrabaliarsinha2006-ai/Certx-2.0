
from datetime import datetime, timezone, timedelta

import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from certx.database.database import Base
from certx.models.alert import Alert
from certx.models.scan_history import ScanHistory
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.workers import monitoring_worker


@pytest.fixture
def anomaly_worker_db(tmp_path, monkeypatch):
    database_path = tmp_path / "worker_anomaly.db"

    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    fixed_now = datetime.now(timezone.utc).replace(tzinfo=None)

    monkeypatch.setattr(
        monitoring_worker,
        "SessionLocal",
        TestSessionLocal,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "utc_now",
        lambda: fixed_now,
    )

    yield TestSessionLocal, fixed_now

    engine.dispose()


def make_scan(
    fingerprint="fingerprint-original",
    protocol="TLSv1.3",
):
    return {
        "scan_status": "SUCCESS",
        "certificate": {
            "fingerprint_sha256": fingerprint,
            "issuer": "Example Test CA",
            "subject_alternative_names": {
                "extension_present": True,
                "dns_names": ["example.com"],
                "ip_addresses": [],
            },
        },
        "tls": {
            "protocol": protocol,
            "cipher": "TLS_AES_256_GCM_SHA384",
            "handshake_latency_ms": 100.0,
        },
    }


def make_assessment():
    return {
        "security_score": 100,
        "risk_level": "LOW",
        "findings": [],
        "assessment_status": "SUCCESS",
    }


def create_claimed_task(session_factory, now, monkeypatch):
    worker_id = "anomaly-test-worker"

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        worker_id,
    )

    db = session_factory()

    try:
        task_result = enqueue_monitoring_task(
            db=db,
            hostname="www.python.org",
            port=443,
            monitored_domain_id=None,
            max_attempts=3,
        )

        task_id = task_result["task_id"]

        task = db.get(MonitoringTask, task_id)
        task.available_at = now - timedelta(seconds=5)

        db.commit()

    finally:
        db.close()

    status, task_data = monitoring_worker.claim_task(task_id)

    assert status == "CLAIMED"
    assert task_data is not None

    return task_data, worker_id


def insert_previous_scan(session_factory, now, scan_result):
    db = session_factory()

    try:
        history = ScanHistory(
            hostname="www.python.org",
            port=443,
            security_score=100,
            risk_level="LOW",
            scan_status="SUCCESS",
            scan_result=scan_result,
            scanned_at=now - timedelta(minutes=5),
        )

        db.add(history)
        db.commit()

        return history.id

    finally:
        db.close()


def test_first_scan_creates_no_anomaly_alert(
    anomaly_worker_db,
    monkeypatch,
):
    session_factory, now = anomaly_worker_db

    task_data, worker_id = create_claimed_task(
        session_factory,
        now,
        monkeypatch,
    )

    result = make_scan()
    assessment = make_assessment()

    saved = monitoring_worker.save_successful_scan(
        task_data,
        worker_id,
        result,
        assessment,
    )

    assert saved is True
    assert result["anomaly_findings"] == []

    db = session_factory()

    try:
        history = db.execute(
            select(ScanHistory).where(
                ScanHistory.hostname == "www.python.org"
            )
        ).scalar_one()

        assert history.scan_status == "SUCCESS"
        assert history.scan_result["anomaly_findings"] == []

        alerts = db.execute(
            select(Alert).where(
                Alert.hostname == "www.python.org"
            )
        ).scalars().all()

        assert alerts == []

        task = db.get(MonitoringTask, task_data["id"])
        assert task.status == "SUCCEEDED"
        assert task.locked_by is None

    finally:
        db.close()


def test_certificate_fingerprint_change_creates_medium_alert(
    anomaly_worker_db,
    monkeypatch,
):
    session_factory, now = anomaly_worker_db

    previous_scan = make_scan(
        fingerprint="old-certificate-fingerprint",
    )

    insert_previous_scan(
        session_factory,
        now,
        previous_scan,
    )

    task_data, worker_id = create_claimed_task(
        session_factory,
        now,
        monkeypatch,
    )

    result = make_scan(
        fingerprint="new-certificate-fingerprint",
    )

    saved = monitoring_worker.save_successful_scan(
        task_data,
        worker_id,
        result,
        make_assessment(),
    )

    assert saved is True

    fingerprint_findings = [
        finding
        for finding in result["anomaly_findings"]
        if finding["issue"] == "Certificate fingerprint changed"
    ]

    assert len(fingerprint_findings) == 1
    assert fingerprint_findings[0]["severity"] == "MEDIUM"

    db = session_factory()

    try:
        alert = db.execute(
            select(Alert).where(
                Alert.hostname == "www.python.org",
                Alert.issue == "Certificate fingerprint changed",
            )
        ).scalar_one()

        assert alert.severity == "MEDIUM"
        assert alert.status == "ACTIVE"

        history = db.get(ScanHistory, alert.scan_id)

        assert history is not None
        assert (
            history.scan_result["anomaly_findings"]
            == result["anomaly_findings"]
        )

    finally:
        db.close()


def test_tls_protocol_downgrade_creates_high_alert(
    anomaly_worker_db,
    monkeypatch,
):
    session_factory, now = anomaly_worker_db

    previous_scan = make_scan(protocol="TLSv1.3")

    insert_previous_scan(
        session_factory,
        now,
        previous_scan,
    )

    task_data, worker_id = create_claimed_task(
        session_factory,
        now,
        monkeypatch,
    )

    result = make_scan(protocol="TLSv1.1")

    saved = monitoring_worker.save_successful_scan(
        task_data,
        worker_id,
        result,
        make_assessment(),
    )

    assert saved is True

    downgrade_findings = [
        finding
        for finding in result["anomaly_findings"]
        if finding["issue"] == "TLS protocol downgrade detected"
    ]

    assert len(downgrade_findings) == 1
    assert downgrade_findings[0]["severity"] == "HIGH"

    db = session_factory()

    try:
        alert = db.execute(
            select(Alert).where(
                Alert.hostname == "www.python.org",
                Alert.issue == "TLS protocol downgrade detected",
            )
        ).scalar_one()

        assert alert.severity == "HIGH"
        assert alert.status == "ACTIVE"

        history = db.get(ScanHistory, alert.scan_id)

        assert history is not None
        assert history.scan_result["tls"]["protocol"] == "TLSv1.1"

    finally:
        db.close()


def test_starttls_configuration_flows_through_worker(
    anomaly_worker_db,
    monkeypatch,
):
    session_factory, now = anomaly_worker_db
    worker_id = "starttls-integration-worker"

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        worker_id,
    )

    # Create a STARTTLS task in the queue.
    db = session_factory()

    try:
        task_result = enqueue_monitoring_task(
            db=db,
            hostname="www.python.org",
            port=587,
            monitored_domain_id=None,
            max_attempts=3,
            connection_mode="STARTTLS",
            starttls_protocol="SMTP",
            ca_bundle_id="INTERNAL",
        )

        task_id = task_result["task_id"]

        task = db.get(MonitoringTask, task_id)
        task.available_at = now - timedelta(seconds=5)

        db.commit()

        outbox_event = db.execute(
            select(OutboxEvent).where(
                OutboxEvent.monitoring_task_id == task_id
            )
        ).scalar_one()

        assert outbox_event.payload["connection_mode"] == "STARTTLS"
        assert outbox_event.payload["starttls_protocol"] == "SMTP"
        assert outbox_event.payload["ca_bundle_id"] == "INTERNAL"

    finally:
        db.close()

    # Mock the network scanner and assessment.
    scanner_calls = []

    def mock_scan_certificate(hostname, port, **kwargs):
        scanner_calls.append({
            "hostname": hostname,
            "port": port,
            **kwargs,
        })
        return make_scan()

    monkeypatch.setattr(
        monitoring_worker,
        "scan_certificate",
        mock_scan_certificate,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "assess_certificate",
        lambda result: make_assessment(),
    )

    # Prevent a real heartbeat thread from running.
    monkeypatch.setattr(
        monitoring_worker,
        "heartbeat_loop",
        lambda *args, **kwargs: None,
    )

    # Execute the actual worker task lifecycle.
    monitoring_worker.execute_task(task_id)

    # Verify scanner configuration.
    assert scanner_calls == [{
        "hostname": "www.python.org",
        "port": 587,
        "connection_mode": "STARTTLS",
        "starttls_protocol": "SMTP",
        "ca_bundle_id": "INTERNAL",
    }]

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        assert task.status == "SUCCEEDED"

        history = db.execute(
            select(ScanHistory).where(
                ScanHistory.hostname == "www.python.org",
                ScanHistory.port == 587,
            )
        ).scalar_one()

        assert history.connection_mode == "STARTTLS"
        assert history.starttls_protocol == "SMTP"
        assert history.ca_bundle_id == "INTERNAL"
        assert history.scan_status == "SUCCESS"

    finally:
        db.close()
