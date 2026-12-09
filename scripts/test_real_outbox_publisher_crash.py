
import json
import os
import subprocess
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


CRASH_EXIT_CODE = 73


def create_connection():

    username = os.getenv("RABBITMQ_DEFAULT_USER")
    password = os.getenv("RABBITMQ_DEFAULT_PASS")

    if not username or not password:
        raise RuntimeError(
            "RabbitMQ credentials are missing."
        )

    credentials = pika.PlainCredentials(
        username,
        password
    )

    parameters = pika.ConnectionParameters(
        host="127.0.0.1",
        port=5672,
        credentials=credentials,
        heartbeat=60,
        blocked_connection_timeout=30
    )

    return pika.BlockingConnection(parameters)


def get_queue_count():

    connection = create_connection()

    try:

        channel = connection.channel()

        result = channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True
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
                OutboxEvent.attempts < 10
            )
        ).scalar_one()

        if count != 0:

            raise RuntimeError(
                "Existing due pending events found. "
                "Investigate before running this test."
            )

    finally:

        db.close()


def get_event_status(event_id):

    db = SessionLocal()

    try:

        event = db.execute(
            select(OutboxEvent).where(
                OutboxEvent.id == event_id
            )
        ).scalar_one()

        return event.status

    finally:

        db.close()


def start_crashing_publisher():

    crash_code = """
import os

from pika.adapters.blocking_connection import BlockingChannel

from certx.services.outbox_publisher import publish_pending_events

original_basic_publish = BlockingChannel.basic_publish

def publish_then_crash(self, *args, **kwargs):

    result = original_basic_publish(
        self,
        *args,
        **kwargs
    )

    print(
        "RABBITMQ CONFIRMED MESSAGE. "
        "TERMINATING PUBLISHER PROCESS NOW.",
        flush=True
    )

    os._exit(73)

BlockingChannel.basic_publish = publish_then_crash

publish_pending_events()

"""

    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            crash_code
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )

    return process


def consume_test_messages(expected_task_id, expected_event_key):

    connection = create_connection()

    received = []

    try:

        channel = connection.channel()

        for _ in range(2):

            method, properties, body = channel.basic_get(
                queue=QUEUE_NAME,
                auto_ack=False
            )

            if method is None:

                raise RuntimeError(
                    "Expected two messages but fewer were available."
                )

            payload = json.loads(
                body.decode("utf-8")
            )

            message = {
                "task_id": payload.get("task_id"),
                "message_id": properties.message_id
            }

            if message["task_id"] != expected_task_id:

                channel.basic_nack(
                    method.delivery_tag,
                    requeue=True
                )

                raise RuntimeError(
                    "Unexpected task ID received."
                )

            if message["message_id"] != expected_event_key:

                channel.basic_nack(
                    method.delivery_tag,
                    requeue=True
                )

                raise RuntimeError(
                    "Unexpected event key received."
                )

            channel.basic_ack(
                method.delivery_tag
            )

            received.append(message)

        return received

    finally:

        connection.close()


def cleanup_task(task_id):

    db = SessionLocal()

    try:

        task = db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id == task_id
            )
        ).scalar_one_or_none()

        if task is not None:

            db.delete(task)

            db.commit()

            print("TEST DATABASE CLEANUP: COMPLETE")

    except Exception:

        db.rollback()
        raise

    finally:

        db.close()


def main():

    task_id = None
    process = None

    try:

        print("\nTEST 1: CHECK RABBITMQ QUEUE")

        queue_count = get_queue_count()

        print("RABBITMQ READY MESSAGES:", queue_count)

        if queue_count != 0:

            raise RuntimeError(
                "RabbitMQ queue is not empty. "
                "Stop and investigate."
            )

        print("\nTEST 2: CHECK EXISTING OUTBOX EVENTS")

        check_pending_events()

        print("NO EXISTING DUE PENDING EVENTS FOUND")

        print("\nTEST 3: CREATE TEST TASK")

        db = SessionLocal()

        try:

            result = enqueue_monitoring_task(
                db=db,
                hostname="www.python.org",
                port=443,
                monitored_domain_id=None,
                max_attempts=3
            )

            task_id = result["task_id"]

            event = db.execute(
                select(OutboxEvent).where(
                    OutboxEvent.monitoring_task_id == task_id,
                    OutboxEvent.status == "PENDING"
                )
            ).scalars().first()

            if event is None:

                raise RuntimeError(
                    "Outbox event was not created."
                )

            event_id = event.id
            event_key = event.event_key

        finally:

            db.close()

        print("TASK ID:", task_id)
        print("EVENT ID:", event_id)
        print("EVENT KEY:", event_key)

        print("\nTEST 4: START REAL PUBLISHER PROCESS")

        process = start_crashing_publisher()

        try:

            output, _ = process.communicate(
                timeout=30
            )

        except subprocess.TimeoutExpired:

            process.kill()

            process.communicate()

            raise RuntimeError(
                "Crashing publisher did not terminate in time."
            )

        print("\nCRASHING PUBLISHER OUTPUT:")
        print(output)

        print("PUBLISHER EXIT CODE:", process.returncode)

        if process.returncode != CRASH_EXIT_CODE:

            raise RuntimeError(
                "Publisher did not terminate at the expected "
                "crash point."
            )

        print("\nTEST 5: VERIFY CRASH STATE")

        time.sleep(2)

        status = get_event_status(event_id)
        queue_count = get_queue_count()

        print("DATABASE EVENT STATUS:", status)
        print("RABBITMQ READY MESSAGES:", queue_count)

        if status != "PENDING":

            raise RuntimeError(
                "Expected event to remain PENDING after crash."
            )

        if queue_count != 1:

            raise RuntimeError(
                "Expected exactly one RabbitMQ message "
                "after the publisher crash."
            )

        print("\nREAL PUBLISHER CRASH CONFIRMED")

        print("\nTEST 6: RESTART THE REAL OUTBOX PUBLISHER")

        published_count = publish_pending_events()

        print("EVENTS PUBLISHED AFTER RESTART:", published_count)

        status = get_event_status(event_id)
        queue_count = get_queue_count()

        print("DATABASE EVENT STATUS:", status)
        print("RABBITMQ READY MESSAGES:", queue_count)

        if status != "PUBLISHED":

            raise RuntimeError(
                "Event was not marked PUBLISHED after recovery."
            )

        if published_count != 1:

            raise RuntimeError(
                "Expected exactly one event to be republished."
            )

        if queue_count != 2:

            raise RuntimeError(
                "Expected two messages after recovery."
            )

        print("\nTEST 7: VERIFY BOTH MESSAGES")

        messages = consume_test_messages(
            task_id,
            event_key
        )

        print("FIRST MESSAGE:", messages[0])
        print("SECOND MESSAGE:", messages[1])

        if messages[0] != messages[1]:

            raise RuntimeError(
                "Duplicate messages do not have identical contents."
            )

        if get_queue_count() != 0:

            raise RuntimeError(
                "RabbitMQ test messages were not fully acknowledged."
            )

        print("\nREAL OUTBOX PUBLISHER CRASH TEST: SUCCESS")
        print("PUBLISHER PROCESS WAS ACTUALLY TERMINATED.")
        print("RABBITMQ HAD ALREADY CONFIRMED THE FIRST MESSAGE.")
        print("POSTGRESQL RETAINED THE PENDING EVENT.")
        print("THE RESTARTED PUBLISHER RECOVERED THE EVENT.")
        print("BOTH MESSAGES HAD THE SAME EVENT KEY.")
        print("BOTH RABBITMQ MESSAGES WERE ACKNOWLEDGED.")

    finally:

        if process is not None and process.poll() is None:

            process.kill()
            process.wait()

        if task_id is not None:

            cleanup_task(task_id)


if __name__ == "__main__":

    main()
