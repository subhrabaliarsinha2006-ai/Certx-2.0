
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


def publish_task_messages(task_ids):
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

                message = json.dumps(event.payload).encode("utf-8")

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=message,
                    properties=properties,
                    mandatory=True
                )

                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)

                print(
                    "PUBLISHED TASK:",
                    task_id,
                    "HOST:",
                    event.payload.get("hostname")
                )

            db.commit()

        except Exception:
            db.rollback()
            raise

        finally:
            db.close()

    finally:
        connection.close()


def main():
    db = SessionLocal()
    task_ids = []

    try:
        print("\nTEST 1: CREATE TWO INDEPENDENT TASKS")

        for hostname in HOSTNAMES:
            result = enqueue_monitoring_task(
                db=db,
                hostname=hostname,
                port=443,
                monitored_domain_id=None,
                max_attempts=3
            )

            task_id = result["task_id"]
            task_ids.append(task_id)

            print("TASK ID:", task_id)
            print("HOSTNAME:", hostname)
            print("STATUS:", result["status"])

        print("\nTEST 2: PUBLISH BOTH TASKS")

        publish_task_messages(task_ids)

        print("\nTEST 3: WAIT FOR BOTH WORKERS")

        print("Check Terminal 1 and Terminal 2.")
        print("Wait until both tasks have finished.")

        input(
            "\nPress Enter after checking both worker terminals..."
        )

        print("\nTEST 4: VERIFY RESULTS")

        db.expire_all()

        tasks = db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id.in_(task_ids)
            ).order_by(MonitoringTask.id)
        ).scalars().all()

        all_successful = True
        all_attempts_once = True

        for task in tasks:
            print("\nTASK ID:", task.id)
            print("HOSTNAME:", task.hostname)
            print("STATUS:", task.status)
            print("ATTEMPTS:", task.attempts)
            print("LAST ERROR:", task.last_error)

            if task.status != "SUCCEEDED":
                all_successful = False

            if task.attempts != 1:
                all_attempts_once = False

        if all_successful and all_attempts_once:
            print("\nPARALLEL TASK EXECUTION: SUCCESS")
            print("BOTH INDEPENDENT TASKS SUCCEEDED.")
        else:
            print("\nPARALLEL TASK EXECUTION: NEEDS INVESTIGATION")

    finally:
        db.close()


if __name__ == "__main__":
    main()
