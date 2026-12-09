
import sys
import os
import json
import time
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pika
from dotenv import load_dotenv
from sqlalchemy import select

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.workers.monitoring_worker import recover_expired_tasks


QUEUE_NAME = "certx.monitoring.tasks"


def get_task(task_id):
    db = SessionLocal()

    try:
        return db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id == task_id
            )
        ).scalar_one()

    finally:
        db.close()


def publish_retry_event(event_id):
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

    connection = pika.BlockingConnection(parameters)

    try:
        channel = connection.channel()

        channel.queue_declare(
            queue=QUEUE_NAME,
            durable=True,
        )

        channel.confirm_delivery()

        db = SessionLocal()

        try:
            with db.begin():
                event = db.execute(
                    select(OutboxEvent)
                    .where(OutboxEvent.id == event_id)
                    .with_for_update()
                ).scalar_one()

                if event.status != "PENDING":
                    raise RuntimeError(
                        "Retry event is not pending."
                    )

                if event.available_at > datetime.now(timezone.utc):
                    raise RuntimeError(
                        "Retry event is not due yet."
                    )

                properties = pika.BasicProperties(
                    content_type="application/json",
                    delivery_mode=2,
                    message_id=event.event_key,
                    type=event.event_type,
                )

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=json.dumps(event.payload).encode("utf-8"),
                    properties=properties,
                    mandatory=True,
                )

                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)
                event.last_error = None

            print("RETRY EVENT PUBLISHED:", event_id)

        finally:
            db.close()

    finally:
        connection.close()


def main():
    print("\nTEST 1: CREATE CRASH-RECOVERY TASK")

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

        print("CREATED TASK:", task_id)

    finally:
        db.close()

    print("\nTEST 2: SIMULATE WORKER CLAIM AND CRASH")

    db = SessionLocal()

    try:
        with db.begin():
            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
                .with_for_update()
            ).scalar_one()

            task.status = "RUNNING"
            task.attempts = 1
            task.locked_by = "certx-crashed-worker"
            task.locked_until = (
                datetime.now(timezone.utc)
                - timedelta(seconds=5)
            )
            task.started_at = datetime.now(timezone.utc)
            task.last_error = "Simulated worker crash."

            initial_events = db.execute(
                select(OutboxEvent).where(
                    OutboxEvent.monitoring_task_id == task_id,
                    OutboxEvent.status == "PENDING",
                )
            ).scalars().all()

            for event in initial_events:
                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)

        print("TASK STATUS: RUNNING")
        print("WORKER: certx-crashed-worker")
        print("LEASE: EXPIRED")
        print("INITIAL EVENT: MARKED AS ALREADY DELIVERED")

    finally:
        db.close()

    print("\nTEST 3: RECOVER EXPIRED TASK")

    recovered = recover_expired_tasks()

    print("RECOVERED TASK COUNT:", recovered)

    task = get_task(task_id)

    print("TASK STATUS:", task.status)
    print("ATTEMPTS:", task.attempts)
    print("LOCKED BY:", task.locked_by)

    if task.status != "RETRY_WAIT":
        print("\nCRASH RECOVERY TEST FAILED.")
        return

    print("\nTEST 4: MAKE RETRY EVENT DUE")

    db = SessionLocal()

    try:
        with db.begin():
            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
                .with_for_update()
            ).scalar_one()

            task.available_at = datetime.now(timezone.utc)

            retry_event = db.execute(
                select(OutboxEvent)
                .where(
                    OutboxEvent.monitoring_task_id == task_id,
                    OutboxEvent.event_type == "MONITORING_TASK_RETRY",
                    OutboxEvent.status == "PENDING",
                )
                .order_by(OutboxEvent.id.desc())
            ).scalars().first()

            if retry_event is None:
                raise RuntimeError(
                    "Retry outbox event was not created."
                )

            retry_event.available_at = datetime.now(timezone.utc)
            retry_event_id = retry_event.id

        print("RETRY EVENT ID:", retry_event_id)
        print("RETRY EVENT STATUS: PENDING")
        print("RETRY EVENT: MADE DUE")

    finally:
        db.close()

    print("\nTEST 5: START THE SECOND WORKER")

    input(
        "\nStart a worker in Terminal 1 using "
        "'python -m certx.workers.monitoring_worker'. "
        "Wait until it displays WORKER STARTED, "
        "then return here and press Enter."
    )

    print("\nTEST 6: PUBLISH ONLY THE RETRY EVENT")

    publish_retry_event(retry_event_id)

    print("\nTEST 7: WAIT FOR TASK COMPLETION")

    deadline = time.monotonic() + 90

    while time.monotonic() < deadline:
        task = get_task(task_id)

        if task.status in (
            "SUCCEEDED",
            "FAILED",
            "CANCELLED",
        ):
            break

        time.sleep(1)

    task = get_task(task_id)

    print("\nFINAL TASK STATUS:", task.status)
    print("EXECUTION ATTEMPTS:", task.attempts)
    print("LAST ERROR:", task.last_error)

    if task.status == "SUCCEEDED" and task.attempts == 2:
        print("\nCRASH RECOVERY TEST: SUCCESS")
        print("EXPIRED TASK WAS RECOVERED AND RETRIED.")
    else:
        print("\nCRASH RECOVERY TEST: INCOMPLETE")
        print("CHECK THE WORKER TERMINAL FOR ERRORS.")


if __name__ == "__main__":
    main()
