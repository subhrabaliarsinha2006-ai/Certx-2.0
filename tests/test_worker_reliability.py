
from datetime import datetime, timezone, timedelta

import pytest

from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker

from certx.database.database import Base
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.workers import monitoring_worker


@pytest.fixture
def worker_test_db(tmp_path, monkeypatch):
    database_path = tmp_path / "worker_reliability.db"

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

    # SQLite returns timezone-aware DateTime values as naive datetimes.
    # Use a matching naive UTC clock for these isolated tests.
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


def create_test_task(session_factory, now, max_attempts=3):
    db = session_factory()

    try:
        result = enqueue_monitoring_task(
            db=db,
            hostname="www.python.org",
            port=443,
            monitored_domain_id=None,
            max_attempts=max_attempts,
        )

        task_id = result["task_id"]

        task = db.get(MonitoringTask, task_id)
        task.available_at = now - timedelta(seconds=5)

        db.commit()

        return task_id

    finally:
        db.close()


def test_pending_task_can_be_claimed(worker_test_db, monkeypatch):
    session_factory, now = worker_test_db

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        "test-worker-one",
    )

    task_id = create_test_task(session_factory, now)

    status, task_data = monitoring_worker.claim_task(task_id)

    assert status == "CLAIMED"
    assert task_data["id"] == task_id
    assert task_data["hostname"] == "www.python.org"
    assert task_data["attempts"] == 1

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        assert task.status == "RUNNING"
        assert task.attempts == 1
        assert task.locked_by == "test-worker-one"
        assert task.locked_until is not None

    finally:
        db.close()


def test_active_lease_prevents_second_claim(worker_test_db, monkeypatch):
    session_factory, now = worker_test_db

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        "test-worker-one",
    )

    task_id = create_test_task(session_factory, now)

    first_status, first_data = monitoring_worker.claim_task(task_id)

    assert first_status == "CLAIMED"
    assert first_data is not None

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        "test-worker-two",
    )

    second_status, second_data = monitoring_worker.claim_task(task_id)

    assert second_status == "ALREADY_RUNNING"
    assert second_data is None

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        assert task.status == "RUNNING"
        assert task.attempts == 1
        assert task.locked_by == "test-worker-one"

    finally:
        db.close()


def test_expired_lease_creates_retry_event(worker_test_db):
    session_factory, now = worker_test_db

    task_id = create_test_task(session_factory, now)

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        task.status = "RUNNING"
        task.attempts = 1
        task.locked_by = "crashed-worker"
        task.locked_until = now - timedelta(seconds=5)
        task.last_error = None

        db.commit()

    finally:
        db.close()

    recovered = monitoring_worker.recover_expired_tasks()

    assert recovered == 1

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        assert task.status == "RETRY_WAIT"
        assert task.attempts == 1
        assert task.locked_by is None
        assert task.locked_until is None
        assert task.available_at > now
        assert "lease expired" in task.last_error.lower()

        retry_events = db.execute(
            select(func.count(OutboxEvent.id)).where(
                OutboxEvent.monitoring_task_id == task_id,
                OutboxEvent.event_type == "MONITORING_TASK_RETRY",
            )
        ).scalar_one()

        assert retry_events == 1

    finally:
        db.close()


def test_expired_lease_at_max_attempts_marks_task_failed(worker_test_db):
    session_factory, now = worker_test_db

    task_id = create_test_task(
        session_factory,
        now,
        max_attempts=2,
    )

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        task.status = "RUNNING"
        task.attempts = 2
        task.locked_by = "crashed-worker"
        task.locked_until = now - timedelta(seconds=5)
        task.last_error = None

        db.commit()

    finally:
        db.close()

    recovered = monitoring_worker.recover_expired_tasks()

    assert recovered == 1

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        assert task.status == "FAILED"
        assert task.attempts == 2
        assert task.completed_at is not None
        assert task.locked_by is None
        assert task.locked_until is None
        assert "lease expired" in task.last_error.lower()

        retry_events = db.execute(
            select(func.count(OutboxEvent.id)).where(
                OutboxEvent.monitoring_task_id == task_id,
                OutboxEvent.event_type == "MONITORING_TASK_RETRY",
            )
        ).scalar_one()

        assert retry_events == 0

    finally:
        db.close()
