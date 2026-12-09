
import sys
import json
import os

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pika
from dotenv import load_dotenv

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    create_rabbitmq_connection,
    publish_pending_events,
    QUEUE_NAME
)


load_dotenv(PROJECT_ROOT / ".env")

db = SessionLocal()

task_id = None
connection = None

try:
    print("TEST 1: Create temporary monitoring task")

    result = enqueue_monitoring_task(
        db=db,
        hostname="publisher-test.example",
        port=443
    )

    task_id = result["task_id"]
    event_id = result["event_id"]

    print("TASK CREATION: SUCCESS")
    print("TASK ID:", task_id)
    print("EVENT ID:", event_id)

    print("\nTEST 2: Publish outbox event")

    published_count = publish_pending_events()

    assert published_count >= 1

    event = db.get(OutboxEvent, event_id)

    assert event is not None
    assert event.status == "PUBLISHED"
    assert event.published_at is not None

    expected_event_key = event.event_key

    print("PUBLISHER EXECUTION: SUCCESS")
    print("EVENT STATUS:", event.status)
    print("PUBLISHED TIMESTAMP: PRESENT")

    print("\nTEST 3: Verify RabbitMQ message")

    connection, channel = create_rabbitmq_connection()

    method, properties, body = channel.basic_get(
        queue=QUEUE_NAME,
        auto_ack=False
    )

    if method is None:
        raise AssertionError("No message found in RabbitMQ queue.")

    message = json.loads(body.decode("utf-8"))

    assert properties.message_id == expected_event_key
    assert message["task_id"] == task_id
    assert message["hostname"] == "publisher-test.example"
    assert message["port"] == 443

    channel.basic_ack(
        delivery_tag=method.delivery_tag
    )

    print("RABBITMQ MESSAGE RECEIVED: SUCCESS")
    print("MESSAGE ID VERIFICATION: SUCCESS")
    print("MESSAGE PAYLOAD VERIFICATION: SUCCESS")
    print("MESSAGE ACKNOWLEDGEMENT: SUCCESS")

finally:

    if connection is not None and connection.is_open:
        connection.close()

    if task_id is not None:
        db.query(MonitoringTask).filter(
            MonitoringTask.id == task_id
        ).delete(synchronize_session=False)

        db.commit()

    db.close()

    print("\nTEST DATABASE CLEANUP: COMPLETE")
