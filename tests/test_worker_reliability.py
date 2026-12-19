
from datetime import datetime, timezone, timedelta

import pytest

from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import SQLAlchemyError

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

    retry_metric_before = (
        monitoring_worker.TASKS_RETRIED._value.get()
    )

    failed_metric_before = (
        monitoring_worker.TASKS_PERMANENTLY_FAILED._value.get()
    )

    recovered = monitoring_worker.recover_expired_tasks()

    assert recovered == 1

    # Verify Prometheus retry metric.
    assert (
        monitoring_worker.TASKS_RETRIED._value.get()
        == retry_metric_before + 1
    )

    # A retry must not count as a permanent failure.
    assert (
        monitoring_worker.TASKS_PERMANENTLY_FAILED._value.get()
        == failed_metric_before
    )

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

        retry_event = db.execute(
            select(OutboxEvent).where(
                OutboxEvent.monitoring_task_id == task_id,
                OutboxEvent.event_type == "MONITORING_TASK_RETRY",
            )
        ).scalar_one()

        assert retry_event.payload["connection_mode"] == "TLS"
        assert retry_event.payload["starttls_protocol"] == "NONE"
        assert retry_event.payload["ca_bundle_id"] is None
        assert retry_event.status == "PENDING"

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

    retry_metric_before = (
        monitoring_worker.TASKS_RETRIED._value.get()
    )

    failed_metric_before = (
        monitoring_worker.TASKS_PERMANENTLY_FAILED._value.get()
    )

    recovered = monitoring_worker.recover_expired_tasks()

    assert recovered == 1

    # Verify Prometheus permanent-failure metric.
    assert (
        monitoring_worker.TASKS_PERMANENTLY_FAILED._value.get()
        == failed_metric_before + 1
    )

    # A permanent failure must not count as a retry.
    assert (
        monitoring_worker.TASKS_RETRIED._value.get()
        == retry_metric_before
    )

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


def test_worker_continues_after_database_recovery_error(
    monkeypatch,
    capsys,
):
    class FakeChannel:
        is_open = True
        cancelled = False

        def consume(self, **kwargs):
            return iter([
                (None, None, None),
                (None, None, None),
            ])

        def cancel(self):
            self.cancelled = True
            self.is_open = False

    class FakeConnection:
        is_open = True
        closed = False

        def close(self):
            self.closed = True
            self.is_open = False

    fake_channel = FakeChannel()
    fake_connection = FakeConnection()

    recovery_attempts = 0
    connection_attempts = 0

    def simulated_recovery():
        nonlocal recovery_attempts
        recovery_attempts += 1

        if recovery_attempts == 1:
            raise SQLAlchemyError("database unavailable")

        return 0

    def simulated_connection():
        nonlocal connection_attempts
        connection_attempts += 1

        if connection_attempts == 1:
            return fake_connection, fake_channel

        raise KeyboardInterrupt

    monkeypatch.setattr(
        monitoring_worker,
        "start_http_server",
        lambda **kwargs: None,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "create_rabbitmq_connection",
        simulated_connection,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "recover_expired_tasks",
        simulated_recovery,
    )

    monitoring_worker.start_worker()

    captured = capsys.readouterr()

    assert recovery_attempts == 2
    assert connection_attempts == 2
    assert "DATABASE ERROR DURING TASK RECOVERY" in captured.out
    assert "database unavailable" in captured.out
    assert fake_channel.cancelled is True
    assert fake_connection.closed is True
    assert "WORKER STOPPED" in captured.out


def test_worker_reconnects_with_exponential_backoff(
    monkeypatch,
):
    class FakeChannel:
        is_open = True
        cancelled = False

        def consume(self, **kwargs):
            raise KeyboardInterrupt

        def cancel(self):
            self.cancelled = True
            self.is_open = False

    class FakeConnection:
        is_open = True
        closed = False

        def close(self):
            self.closed = True
            self.is_open = False

    fake_channel = FakeChannel()
    fake_connection = FakeConnection()

    connection_attempts = 0
    sleep_delays = []

    def simulated_connection():
        nonlocal connection_attempts
        connection_attempts += 1

        if connection_attempts <= 3:
            raise monitoring_worker.pika.exceptions.StreamLostError(
                "simulated RabbitMQ connection loss"
            )

        return fake_connection, fake_channel

    monkeypatch.setattr(
        monitoring_worker,
        "start_http_server",
        lambda **kwargs: None,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "create_rabbitmq_connection",
        simulated_connection,
    )

    monkeypatch.setattr(
        monitoring_worker.time,
        "sleep",
        lambda delay: sleep_delays.append(delay),
    )

    monitoring_worker.start_worker()

    assert connection_attempts == 4
    assert sleep_delays == [2, 4, 8]
    assert fake_channel.cancelled is True
    assert fake_connection.closed is True


def test_worker_stops_on_rabbitmq_authentication_error(
    monkeypatch,
):
    connection_attempts = 0
    sleep_delays = []

    def simulated_connection():
        nonlocal connection_attempts
        connection_attempts += 1

        raise monitoring_worker.pika.exceptions.ProbableAuthenticationError(
            "simulated invalid RabbitMQ credentials"
        )

    monkeypatch.setattr(
        monitoring_worker,
        "start_http_server",
        lambda **kwargs: None,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "create_rabbitmq_connection",
        simulated_connection,
    )

    monkeypatch.setattr(
        monitoring_worker.time,
        "sleep",
        lambda delay: sleep_delays.append(delay),
    )

    with pytest.raises(
        monitoring_worker.pika.exceptions.ProbableAuthenticationError
    ):
        monitoring_worker.start_worker()

    assert connection_attempts == 1
    assert sleep_delays == []


def test_worker_closes_connection_when_channel_cleanup_fails(
    monkeypatch,
    capsys,
):
    class FakeChannel:
        is_open = True

        def consume(self, **kwargs):
            raise KeyboardInterrupt

        def cancel(self):
            raise RuntimeError("simulated channel cleanup failure")

    class FakeConnection:
        is_open = True
        closed = False

        def close(self):
            self.closed = True
            self.is_open = False

    fake_channel = FakeChannel()
    fake_connection = FakeConnection()

    monkeypatch.setattr(
        monitoring_worker,
        "start_http_server",
        lambda **kwargs: None,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "create_rabbitmq_connection",
        lambda: (fake_connection, fake_channel),
    )

    monitoring_worker.start_worker()

    captured = capsys.readouterr()

    assert fake_connection.closed is True
    assert "RABBITMQ CHANNEL CLEANUP ERROR" in captured.out
    assert "simulated channel cleanup failure" in captured.out
    assert "WORKER STOPPED" in captured.out

def test_duplicate_retry_event_is_not_created(worker_test_db):
    session_factory, now = worker_test_db

    task_id = create_test_task(session_factory, now)

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)

        task.status = "RETRY_WAIT"
        task.attempts = 1

        retry_time = now + timedelta(seconds=10)

        monitoring_worker.create_retry_event(
            db,
            task,
            retry_time,
        )

        db.flush()

        monitoring_worker.create_retry_event(
            db,
            task,
            retry_time,
        )

        db.commit()

        events = db.execute(
            select(OutboxEvent).where(
                OutboxEvent.monitoring_task_id == task_id,
                OutboxEvent.event_type == "MONITORING_TASK_RETRY",
            )
        ).scalars().all()

        assert len(events) == 1

        assert (
            events[0].event_key
            == f"monitoring-task-{task_id}-retry-1"
        )

        assert events[0].status == "PENDING"

    finally:
        db.close()


def test_renew_task_lease_extends_active_lease(worker_test_db, monkeypatch):
    session_factory, now = worker_test_db

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        "test-worker-one",
    )

    task_id = create_test_task(session_factory, now)

    status, _ = monitoring_worker.claim_task(task_id)
    assert status == "CLAIMED"

    assert monitoring_worker.renew_task_lease(
        task_id,
        "test-worker-one",
    ) is True

    db = session_factory()
    try:
        task = db.get(MonitoringTask, task_id)
        expected_expiry = now + timedelta(
            seconds=monitoring_worker.TASK_LEASE_SECONDS
        )

        assert task.locked_until == expected_expiry
    finally:
        db.close()


def test_renew_task_lease_rejects_expired_lease(worker_test_db, monkeypatch):
    session_factory, now = worker_test_db

    monkeypatch.setattr(
        monitoring_worker,
        "WORKER_ID",
        "test-worker-one",
    )

    task_id = create_test_task(session_factory, now)

    status, _ = monitoring_worker.claim_task(task_id)
    assert status == "CLAIMED"

    db = session_factory()
    try:
        task = db.get(MonitoringTask, task_id)
        task.locked_until = now - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    assert monitoring_worker.renew_task_lease(
        task_id,
        "test-worker-one",
    ) is False


def test_heartbeat_database_error_marks_lease_lost(monkeypatch):
    stop_event = __import__("threading").Event()
    lease_lost_event = __import__("threading").Event()

    def failing_renewal(task_id, worker_id):
        raise SQLAlchemyError("simulated database failure")

    monkeypatch.setattr(
        monitoring_worker,
        "renew_task_lease",
        failing_renewal,
    )

    monkeypatch.setattr(
        monitoring_worker,
        "HEARTBEAT_INTERVAL_SECONDS",
        0,
    )

    monitoring_worker.heartbeat_loop(
        123,
        "test-worker-one",
        stop_event,
        lease_lost_event,
    )

    assert lease_lost_event.is_set()
