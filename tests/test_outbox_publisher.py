
import json
from datetime import datetime, timezone, timedelta

import pika
import pytest

from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker

from certx.database.database import Base
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services import outbox_publisher


@pytest.fixture
def publisher_test_db(tmp_path, monkeypatch):
    database_path = tmp_path / "outbox_publisher.db"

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

    monkeypatch.setattr(
        outbox_publisher,
        "SessionLocal",
        TestSessionLocal,
    )

    yield TestSessionLocal

    engine.dispose()


class FakeChannel:
    def __init__(self, publish_error=None):
        self.is_open = True
        self.publish_error = publish_error
        self.published_messages = []

    def basic_publish(
        self,
        exchange,
        routing_key,
        body,
        properties,
        mandatory,
    ):
        if self.publish_error is not None:
            raise self.publish_error

        self.published_messages.append({
            "exchange": exchange,
            "routing_key": routing_key,
            "body": body,
            "properties": properties,
            "mandatory": mandatory,
        })


class FakeConnection:
    def __init__(self):
        self.is_open = True
        self.closed = False

    def close(self):
        self.closed = True
        self.is_open = False


def create_fake_rabbitmq(monkeypatch, publish_error=None):
    channel = FakeChannel(publish_error=publish_error)
    connection = FakeConnection()

    monkeypatch.setattr(
        outbox_publisher,
        "create_rabbitmq_connection",
        lambda: (connection, channel),
    )

    return connection, channel


def create_test_task(session_factory, max_attempts=5):
    db = session_factory()

    try:
        result = enqueue_monitoring_task(
            db=db,
            hostname="publisher-test.example",
            port=443,
            max_attempts=max_attempts,
        )

        return result["task_id"], result["event_id"]

    finally:
        db.close()


def get_event(session_factory, event_id):
    db = session_factory()

    try:
        return db.get(OutboxEvent, event_id)

    finally:
        db.close()


def test_pending_event_is_published_successfully(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    task_id, event_id = create_test_task(session_factory)

    connection, channel = create_fake_rabbitmq(monkeypatch)

    published_count = outbox_publisher.publish_pending_events()

    assert published_count == 1
    assert len(channel.published_messages) == 1
    assert connection.closed is True

    message_record = channel.published_messages[0]

    assert message_record["exchange"] == ""
    assert message_record["routing_key"] == outbox_publisher.QUEUE_NAME
    assert message_record["mandatory"] is True

    properties = message_record["properties"]

    assert properties.content_type == "application/json"
    assert properties.delivery_mode == 2
    assert properties.type == "MONITORING_TASK_REQUESTED"

    event = get_event(session_factory, event_id)

    assert event.status == "PUBLISHED"
    assert event.published_at is not None
    assert event.last_error is None

    message = json.loads(
        message_record["body"].decode("utf-8")
    )

    assert message["task_id"] == task_id
    assert message["hostname"] == "publisher-test.example"
    assert message["port"] == 443
    assert properties.message_id == event.event_key


def test_failed_publish_schedules_exponential_retry(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    _, event_id = create_test_task(session_factory)

    error = RuntimeError("simulated publisher failure")

    connection, channel = create_fake_rabbitmq(
        monkeypatch,
        publish_error=error,
    )

    before = datetime.now(timezone.utc).replace(tzinfo=None)

    published_count = outbox_publisher.publish_pending_events()

    assert published_count == 0
    assert len(channel.published_messages) == 0
    assert connection.closed is True

    event = get_event(session_factory, event_id)

    assert event.status == "PENDING"
    assert event.attempts == 1
    assert "simulated publisher failure" in event.last_error

    # First failure uses a 2-second backoff.
    assert event.available_at >= before + timedelta(seconds=1)


def test_event_becomes_failed_after_maximum_publish_attempts(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    _, event_id = create_test_task(session_factory)

    db = session_factory()

    try:
        event = db.get(OutboxEvent, event_id)
        event.attempts = (
            outbox_publisher.MAX_PUBLISH_ATTEMPTS - 1
        )
        db.commit()

    finally:
        db.close()

    error = RuntimeError("maximum retry test failure")

    connection, channel = create_fake_rabbitmq(
        monkeypatch,
        publish_error=error,
    )

    published_count = outbox_publisher.publish_pending_events()

    assert published_count == 0
    assert len(channel.published_messages) == 0
    assert connection.closed is True

    event = get_event(session_factory, event_id)

    assert event.status == "FAILED"
    assert event.attempts == outbox_publisher.MAX_PUBLISH_ATTEMPTS
    assert "maximum retry test failure" in event.last_error


def test_cancelled_task_event_is_failed_without_publishing(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    task_id, event_id = create_test_task(session_factory)

    db = session_factory()

    try:
        task = db.get(MonitoringTask, task_id)
        task.status = "CANCELLED"
        db.commit()

    finally:
        db.close()

    connection, channel = create_fake_rabbitmq(monkeypatch)

    published_count = outbox_publisher.publish_pending_events()

    assert published_count == 0
    assert len(channel.published_messages) == 0
    assert connection.closed is True

    event = get_event(session_factory, event_id)

    assert event.status == "FAILED"
    assert event.attempts == 0
    assert event.last_error == outbox_publisher.CANCELLED_EVENT_ERROR


def test_amqp_failure_persists_retry_before_reraising(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    _, event_id = create_test_task(session_factory)

    error = pika.exceptions.AMQPConnectionError(
        "simulated RabbitMQ connection failure"
    )

    connection, channel = create_fake_rabbitmq(
        monkeypatch,
        publish_error=error,
    )

    with pytest.raises(pika.exceptions.AMQPConnectionError):
        outbox_publisher.publish_pending_events()

    assert connection.closed is True
    assert len(channel.published_messages) == 0

    event = get_event(session_factory, event_id)

    # The retry state must be committed before the error is re-raised.
    assert event.status == "PENDING"
    assert event.attempts == 1
    assert "simulated RabbitMQ connection failure" in event.last_error


def test_published_event_is_not_published_again(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    task_id, event_id = create_test_task(session_factory)

    db = session_factory()

    try:
        event = db.get(OutboxEvent, event_id)
        event.status = "PUBLISHED"
        event.published_at = datetime.now(timezone.utc)
        db.commit()

    finally:
        db.close()

    connection, channel = create_fake_rabbitmq(monkeypatch)

    published_count = outbox_publisher.publish_pending_events()

    assert published_count == 0
    assert len(channel.published_messages) == 0
    assert connection.closed is True

    event = get_event(session_factory, event_id)

    assert event.status == "PUBLISHED"
    assert event.attempts == 0


def test_publishing_does_not_create_duplicate_monitoring_tasks(
    publisher_test_db,
    monkeypatch,
):
    session_factory = publisher_test_db

    task_id, event_id = create_test_task(session_factory)

    db = session_factory()

    try:
        original_task_count = db.execute(
            select(func.count(MonitoringTask.id))
        ).scalar_one()

    finally:
        db.close()

    connection, channel = create_fake_rabbitmq(monkeypatch)

    first_result = outbox_publisher.publish_pending_events()

    second_result = outbox_publisher.publish_pending_events()

    assert first_result == 1
    assert second_result == 0
    assert len(channel.published_messages) == 1
    assert connection.closed is True

    db = session_factory()

    try:
        final_task_count = db.execute(
            select(func.count(MonitoringTask.id))
        ).scalar_one()

        event_count = db.execute(
            select(func.count(OutboxEvent.id)).where(
                OutboxEvent.monitoring_task_id == task_id
            )
        ).scalar_one()

        assert final_task_count == original_task_count
        assert event_count == 1

    finally:
        db.close()
