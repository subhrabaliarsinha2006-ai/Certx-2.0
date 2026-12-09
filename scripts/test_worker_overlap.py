
import os
import sys
import json
import time
from pathlib import Path
from datetime import datetime, timezone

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


QUEUE_NAME = "certx.monitoring.tasks"

HOSTNAMES = [
    "www.python.org",
    "www.wikipedia.org"
]


def publish_tasks(task_ids):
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
        connection_attempts=3,
        retry_delay=2
    )

    connection = pika.BlockingConnection(parameters)

    try:
        channel = connection.channel()
        channel.queue_declare(queue=QUEUE_NAME, durable=True)
        channel.confirm_delivery()

        db = SessionLocal()

        try:
            for task_id in task_ids:
                event = db.execute(
                    select(OutboxEvent).where(
                        OutboxEvent.monitoring_task_id == task_id
                    )
                ).scalar_one()

                properties = pika.BasicProperties(
                    content_type="application/json",
                    delivery_mode=2,
                    message_id=event.event_key,
                    type=event.event_type
                )

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=json.dumps(event.payload).encode("utf-8"),
                    properties=properties,
                    mandatory=True
                )

                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)

                print("PUBLISHED TASK:", task_id)

            db.commit()

        except Exception:
            db.rollback()
            raise

        finally:
            db.close()

    finally:
        connection.close()


def read_tasks(task_ids):
    db = SessionLocal()

    try:
        tasks = db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id.in_(task_ids)
            ).order_by(MonitoringTask.id)
        ).scalars().all()

        return [
            {
                "id": task.id,
                "hostname": task.hostname,
                "status": task.status,
                "attempts": task.attempts,
                "started_at": task.started_at,
                "completed_at": task.completed_at,
                "last_error": task.last_error
            }
            for task in tasks
        ]

    finally:
        db.close()


def main():
    task_ids = []

    print("\nTEST 1: CREATE TWO INDEPENDENT TASKS")

    db = SessionLocal()

    try:
        for hostname in HOSTNAMES:
            result = enqueue_monitoring_task(
                db=db,
                hostname=hostname,
                port=443,
                monitored_domain_id=None,
                max_attempts=3
            )

            task_ids.append(result["task_id"])

            print(
                "CREATED TASK:",
                result["task_id"],
                hostname
            )

    finally:
        db.close()

    print("\nTEST 2: PUBLISH BOTH TASKS")

    publish_tasks(task_ids)

    print("\nTEST 3: WAIT FOR TASK COMPLETION")

    deadline = time.monotonic() + 120

    while time.monotonic() < deadline:
        results = read_tasks(task_ids)

        if len(results) == 2 and all(
            task["status"] in ("SUCCEEDED", "FAILED", "CANCELLED")
            for task in results
        ):
            break

        time.sleep(1)

    results = read_tasks(task_ids)

    print("\nTEST 4: DATABASE EXECUTION TIMESTAMPS")

    for task in results:
        print("\nTASK ID:", task["id"])
        print("HOSTNAME:", task["hostname"])
        print("STATUS:", task["status"])
        print("ATTEMPTS:", task["attempts"])
        print("STARTED:", task["started_at"])
        print("COMPLETED:", task["completed_at"])
        print("ERROR:", task["last_error"])

    if len(results) != 2:
        print("\nTEST INCOMPLETE: TASK RECORDS NOT FOUND.")
        return

    first, second = results

    if (
        first["status"] != "SUCCEEDED"
        or second["status"] != "SUCCEEDED"
    ):
        print("\nTEST INCOMPLETE: BOTH TASKS DID NOT SUCCEED.")
        return

    if not all(
        task["started_at"] and task["completed_at"]
        for task in results
    ):
        print("\nTEST INCOMPLETE: EXECUTION TIMESTAMPS MISSING.")
        return

    overlap_start = max(
        first["started_at"],
        second["started_at"]
    )

    overlap_end = min(
        first["completed_at"],
        second["completed_at"]
    )

    overlap_seconds = (
        overlap_end - overlap_start
    ).total_seconds()

    print("\nTEST 5: EXECUTION OVERLAP")

    print(
        "OVERLAP DURATION:",
        round(max(0, overlap_seconds), 4),
        "seconds"
    )

    if overlap_seconds > 0:
        print("\nWORKER OVERLAP TEST: SUCCESS")
        print("BOTH TASK EXECUTION INTERVALS OVERLAPPED.")
    else:
        print("\nNO EXECUTION OVERLAP DETECTED.")
        print("FURTHER INVESTIGATION REQUIRED.")


if __name__ == "__main__":
    main()
