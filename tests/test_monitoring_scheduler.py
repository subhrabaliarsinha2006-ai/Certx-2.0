from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import sessionmaker

import certx.main as main_module
import certx.monitoring.scheduler as scheduler_module

from certx.models.monitored_domain import MonitoredDomain
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task


def make_session():
    TestSession = sessionmaker(
        bind=main_module.engine,
        autocommit=False,
        autoflush=False
    )
    return TestSession()


def create_domain(db, hostname, last_scanned_at=None, interval=60):
    domain = MonitoredDomain(
        hostname=hostname,
        port=443,
        connection_mode="TLS",
        starttls_protocol="NONE",
        ca_bundle_id=None,
        interval_minutes=interval,
        is_active=True,
        last_scanned_at=last_scanned_at
    )

    db.add(domain)
    db.commit()
    db.refresh(domain)

    return domain


def test_never_scanned_domain_is_queued():
    db = make_session()

    try:
        domain = create_domain(db, "never-scanned.example")

        result = scheduler_module.enqueue_due_domains(
            db,
            now=datetime.now(timezone.utc)
        )

        assert result["total_registered_domains"] == 1
        assert result["domains_due_for_scan"] == 1
        assert result["queued_tasks"] == 1
        assert result["skipped_active_tasks"] == 0
        assert result["enqueue_failures"] == 0

        task = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == domain.id
            )
            .one()
        )

        event = (
            db.query(OutboxEvent)
            .filter(
                OutboxEvent.monitoring_task_id == task.id
            )
            .one()
        )

        assert task.status == "PENDING"
        assert event.status == "PENDING"
        assert task.hostname == domain.hostname
        assert task.port == domain.port
        assert task.connection_mode == domain.connection_mode

    finally:
        db.close()


def test_domain_not_yet_due_is_not_queued():
    db = make_session()

    try:
        now = datetime.now(timezone.utc)

        domain = create_domain(
            db,
            "not-due.example",
            last_scanned_at=now - timedelta(minutes=10),
            interval=60
        )

        result = scheduler_module.enqueue_due_domains(
            db,
            now=now
        )

        assert result["total_registered_domains"] == 1
        assert result["domains_due_for_scan"] == 0
        assert result["queued_tasks"] == 0
        assert result["enqueue_failures"] == 0

        task_count = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == domain.id
            )
            .count()
        )

        assert task_count == 0

    finally:
        db.close()


def test_existing_active_task_is_not_duplicated():
    db = make_session()

    try:
        domain = create_domain(db, "already-queued.example")

        enqueue_monitoring_task(
            db=db,
            hostname=domain.hostname,
            port=domain.port,
            monitored_domain_id=domain.id,
            connection_mode=domain.connection_mode,
            starttls_protocol=domain.starttls_protocol,
            ca_bundle_id=domain.ca_bundle_id
        )

        result = scheduler_module.enqueue_due_domains(
            db,
            now=datetime.now(timezone.utc)
        )

        assert result["domains_due_for_scan"] == 1
        assert result["queued_tasks"] == 0
        assert result["skipped_active_tasks"] == 1
        assert result["enqueue_failures"] == 0

        task_count = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == domain.id
            )
            .count()
        )

        assert task_count == 1

    finally:
        db.close()


def test_enqueue_failure_does_not_stop_other_domains(monkeypatch):
    db = make_session()

    try:
        first_domain = create_domain(
            db,
            "first-failure.example"
        )

        second_domain = create_domain(
            db,
            "second-success.example"
        )

        original_enqueue = scheduler_module.enqueue_monitoring_task

        def controlled_enqueue(**kwargs):
            if kwargs["hostname"] == first_domain.hostname:
                raise RuntimeError("Simulated enqueue failure")

            return original_enqueue(**kwargs)

        monkeypatch.setattr(
            scheduler_module,
            "enqueue_monitoring_task",
            controlled_enqueue
        )

        result = scheduler_module.enqueue_due_domains(
            db,
            now=datetime.now(timezone.utc)
        )

        assert result["domains_due_for_scan"] == 2
        assert result["queued_tasks"] == 1
        assert result["enqueue_failures"] == 1
        assert result["skipped_active_tasks"] == 0

        failed_task_count = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == first_domain.id
            )
            .count()
        )

        successful_task_count = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == second_domain.id
            )
            .count()
        )

        assert failed_task_count == 0
        assert successful_task_count == 1

    finally:
        db.close()

def test_scheduler_preserves_tls_configuration_in_task_and_outbox():
    db = make_session()

    try:
        domain = MonitoredDomain(
            hostname="smtp-config.example",
            port=587,
            connection_mode="STARTTLS",
            starttls_protocol="SMTP",
            ca_bundle_id="CUSTOM-CA-TEST",
            interval_minutes=60,
            is_active=True,
            last_scanned_at=None,
        )

        db.add(domain)
        db.commit()
        db.refresh(domain)

        result = scheduler_module.enqueue_due_domains(
            db,
            now=datetime.now(timezone.utc),
        )

        assert result["queued_tasks"] == 1
        assert result["enqueue_failures"] == 0

        task = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id == domain.id
            )
            .one()
        )

        event = (
            db.query(OutboxEvent)
            .filter(
                OutboxEvent.monitoring_task_id == task.id
            )
            .one()
        )

        assert task.hostname == "smtp-config.example"
        assert task.port == 587
        assert task.connection_mode == "STARTTLS"
        assert task.starttls_protocol == "SMTP"
        assert task.ca_bundle_id == "CUSTOM-CA-TEST"

        assert event.payload["hostname"] == "smtp-config.example"
        assert event.payload["port"] == 587
        assert event.payload["connection_mode"] == "STARTTLS"
        assert event.payload["starttls_protocol"] == "SMTP"
        assert event.payload["ca_bundle_id"] == "CUSTOM-CA-TEST"

    finally:
        db.close()
