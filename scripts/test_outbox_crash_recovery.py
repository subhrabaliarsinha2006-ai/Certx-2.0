
import json
import os
import sys
import time

from pathlib import Path
from datetime import datetime, timezone

import pika
from dotenv import load_dotenv
from sqlalchemy import select, func

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.outbox_event import OutboxEvent
from certx.models.monitoring_task import MonitoringTask
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    publish_pending_events,
    QUEUE_NAME,
)


def create_connection():
    username = os.getenv("RABBITMQ_DEFAULT_USER")
    password = os.getenv("RABBITMQ_DEFAULT_PASS")

    if not username or not password:
        raise RuntimeError("RabbitMQ credentials are missing.")

    credentials = pika.PlainCredentials(username, password)

    parameters = pika.ConnectionParameters(
        host="127.0.0.1",
        port=5672,
        credentials=credentials,
        heartbeat=60,
        blocked_connection_timeout=30,
    )

    return pika.BlockingConnection(parameters)


def get_queue_count():
    connection = create_connection()

    try:
        channel = connection.channel()

        result = channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True,
        )

        return result.method.message_count

    finally:
        connection.close()


def check_pending_events():
    db = SessionLocal()

    try:
        now = datetime.now(timezone.utc)

        count = db.execute(
            select(func.count(OutboxEvent.id)).where(
                OutboxEvent.status == "PENDING",
                OutboxEvent.available_at <= now,
                OutboxEvent.attempts < 10,
            )
        ).scalar_one()

        if count != 0:
            pending = db.execute(
                select(
                    OutboxEvent.id,
                    OutboxEvent.monitoring_task_id,
                    OutboxEvent.event_key,
                ).where(
                    OutboxEvent.status == "PENDING",
                    OutboxEvent.available_at <= now,
                    OutboxEvent.attempts < 10,
                ).order_by(OutboxEvent.id)
            ).all()

            print("EXISTING DUE PENDING EVENTS:")

            for event in pending:
                print(
                    "EVENT:", event.id,
                    "TASK:", event.monitoring_task_id,
                    "KEY:", event.event_key,
                )

            raise RuntimeError(
                "Other due pending events exist. "
                "No test events were created. "
                "Investigate these events before continuing."
            )

    finally:
        db.close()


def get_event(event_id):
    db = SessionLocal()

    try:
        return db.execute(
            select(OutboxEvent).where(
                OutboxEvent.id == event_id
            )
        ).scalar_one()

    finally:
        db.close()


def simulate_publish_then_crash(event_id):
    connection = create_connection()

    try:
        channel = connection.channel()

        channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True,
        )

        channel.confirm_delivery()

        db = SessionLocal()

        try:
            event = db.execute(
                select(OutboxEvent)
                .where(OutboxEvent.id == event_id)
                .with_for_update()
            ).scalar_one()

            if event.status != "PENDING":
                raise RuntimeError(
                    "Test event is not PENDING."
                )

            message = json.dumps(
                event.payload
            ).encode("utf-8")

            properties = pika.BasicProperties(
                content_type="application/json",
                delivery_mode=2,
                message_id=str(event.event_key),
                type=event.event_type,
            )

            print("\nPUBLISHING EVENT TO RABBITMQ")

            channel.basic_publish(
                exchange="",
                routing_key=QUEUE_NAME,
                body=message,
                properties=properties,
                mandatory=True,
            )

            print("RABBITMQ CONFIRMED MESSAGE.")

            print(
                "SIMULATING PUBLISHER CRASH "
                "BEFORE DATABASE COMMIT."
            )

            # Simulate the crash window:
            # RabbitMQ has accepted the message,
            # but PostgreSQL must retain PENDING.
            db.rollback()

            print("DATABASE TRANSACTION ROLLED BACK.")

        finally:
            db.close()

    finally:
        connection.close()


def consume_test_messages(expected_task_id, expected_event_key):
    connection = create_connection()

    try:
        channel = connection.channel()

        received = []

        for _ in range(2):
            method, properties, body = channel.basic_get(
                queue=QUEUE_NAME,
                auto_ack=False,
            )

            if method is None:
                raise RuntimeError(
                    "Expected two messages, but fewer were available."
                )

            payload = json.loads(body.decode("utf-8"))

            received.append(
                {
                    "task_id": payload.get("task_id"),
                    "message_id": properties.message_id,
                }
            )

            channel.basic_ack(method.delivery_tag)

        for message in received:
            if message["task_id"] != expected_task_id:
                raise RuntimeError(
                    "Unexpected task ID in RabbitMQ message."
                )

            if message["message_id"] != expected_event_key:
                raise RuntimeError(
                    "Unexpected event key in RabbitMQ message."
                )

        return received

    finally:
        connection.close()


def main():
    print("\nTEST 1: CHECK RABBITMQ QUEUE")

    queue_count = get_queue_count()

    print("READY MESSAGE COUNT:", queue_count)

    if queue_count != 0:
        raise RuntimeError(
            "RabbitMQ queue is not empty. Stop and investigate."
        )

    print("\nTEST 2: CHECK EXISTING PENDING OUTBOX EVENTS")

    check_pending_events()

    print("NO OTHER DUE PENDING EVENTS FOUND.")

    print("\nTEST 3: CREATE CRASH-RECOVERY TASK")

    db = SessionLocal()

    try:
        result = enqueue_monitoring_task(
            db=db,
            hostname="www.python.org",
            port=443,
            monitored_domain_id=None,
            max_attempts=3,
        )

        task_id = result["task_id"]

        event = db.execute(
            select(OutboxEvent)
            .where(
                OutboxEvent.monitoring_task_id == task_id,
                OutboxEvent.status == "PENDING",
            )
            .order_by(OutboxEvent.id)
        ).scalars().first()

        if event is None:
            raise RuntimeError(
                "Initial outbox event was not created."
            )

        event_id = event.id
        event_key = event.event_key

    finally:
        db.close()

    print("TASK ID:", task_id)
    print("EVENT ID:", event_id)
    print("EVENT KEY:", event_key)

    print("\nTEST 4: PUBLISH THEN SIMULATE CRASH")

    simulate_publish_then_crash(event_id)

    event = get_event(event_id)

    print("DATABASE EVENT STATUS:", event.status)
    print("RABBITMQ READY MESSAGES:", get_queue_count())

    if event.status != "PENDING":
        raise RuntimeError(
            "Expected database event to remain PENDING."
        )

    if get_queue_count() != 1:
        raise RuntimeError(
            "Expected exactly one message after simulated crash."
        )

    print("\nTEST 5: RUN THE REAL OUTBOX PUBLISHER")

    published = publish_pending_events()

    print("PUBLISHER REPORTED EVENTS:", published)

    event = get_event(event_id)

    print("DATABASE EVENT STATUS:", event.status)
    print("RABBITMQ READY MESSAGES:", get_queue_count())

    if event.status != "PUBLISHED":
        raise RuntimeError(
            "Publisher did not mark the event PUBLISHED."
        )

    if published != 1:
        raise RuntimeError(
            "Expected the publisher to publish exactly one event."
        )

    if get_queue_count() != 2:
        raise RuntimeError(
            "Expected two RabbitMQ messages after republishing."
        )

    print("\nTEST 6: VERIFY BOTH MESSAGES")

    messages = consume_test_messages(
        task_id,
        event_key,
    )

    print("FIRST MESSAGE:", messages[0])
    print("SECOND MESSAGE:", messages[1])

    if messages[0] != messages[1]:
        raise RuntimeError(
            "The two messages do not match."
        )

    print("\nOUTBOX CRASH-RECOVERY TEST: SUCCESS")
    print("RABBITMQ ACCEPTED THE FIRST MESSAGE.")
    print("DATABASE ROLLBACK PRESERVED PENDING STATUS.")
    print("THE REAL PUBLISHER REPUBLISHED THE EVENT.")
    print("DATABASE EVENT WAS MARKED PUBLISHED.")
    print("BOTH MESSAGES HAD THE SAME EVENT KEY.")
    print("RABBITMQ TEST MESSAGES WERE ACKNOWLEDGED.")


if __name__ == "__main__":
    main()
