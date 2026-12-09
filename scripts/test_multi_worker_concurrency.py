
import os
import sys
import json
from pathlib import Path
from datetime import datetime, timezone

import pika
from dotenv import load_dotenv
from sqlalchemy import select, func

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.models.scan_history import ScanHistory
from certx.services.task_queue_service import enqueue_monitoring_task


QUEUE_NAME = "certx.monitoring.tasks"
HOSTNAME = "www.python.org"
PORT = 443


def publish_duplicate_messages(task_id):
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

        channel.queue_declare(
            queue=QUEUE_NAME,
            durable=True
        )

        channel.confirm_delivery()

        db = SessionLocal()

        try:
            event = db.execute(
                select(OutboxEvent).where(
                    OutboxEvent.monitoring_task_id == task_id
                )
            ).scalar_one()

            payload = event.payload
            event_key = event.event_key

            properties = pika.BasicProperties(
                content_type="application/json",
                delivery_mode=2,
                message_id=event_key,
                type=event.event_type
            )

            message = json.dumps(payload).encode("utf-8")

            print("\nPUBLISHING DUPLICATE MESSAGE 1")

            channel.basic_publish(
                exchange="",
                routing_key=QUEUE_NAME,
                body=message,
                properties=properties,
                mandatory=True
            )

            print("FIRST MESSAGE PUBLISHED")

            print("\nPUBLISHING DUPLICATE MESSAGE 2")

            channel.basic_publish(
                exchange="",
                routing_key=QUEUE_NAME,
                body=message,
                properties=properties,
                mandatory=True
            )

            print("SECOND MESSAGE PUBLISHED")

            event.status = "PUBLISHED"
            event.published_at = datetime.now(timezone.utc)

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

    try:
        print("\nTEST 1: RECORD BASELINE SCAN HISTORY")

        baseline_count = db.execute(
            select(func.count(ScanHistory.id)).where(
                ScanHistory.hostname == HOSTNAME,
                ScanHistory.port == PORT
            )
        ).scalar_one()

        print("BASELINE HISTORY COUNT:", baseline_count)

        print("\nTEST 2: CREATE ONE MONITORING TASK")

        result = enqueue_monitoring_task(
            db=db,
            hostname=HOSTNAME,
            port=PORT,
            monitored_domain_id=None,
            max_attempts=3
        )

        task_id = result["task_id"]

        print("TASK ID:", task_id)
        print("HOSTNAME:", HOSTNAME)
        print("INITIAL STATUS:", result["status"])

        print("\nTEST 3: PUBLISH TWO IDENTICAL MESSAGES")

        publish_duplicate_messages(task_id)

        print("\nBOTH MESSAGES PUBLISHED")
        print("TASK ID:", task_id)

        print("\nTEST 4: WAIT FOR BOTH WORKERS")

        print("Check both worker terminals.")
        print("Wait until the task has been processed.")

        input(
            "\nPress Enter after checking both worker terminals..."
        )

        db.expire_all()

        task = db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id == task_id
            )
        ).scalar_one()

        current_count = db.execute(
            select(func.count(ScanHistory.id)).where(
                ScanHistory.hostname == HOSTNAME,
                ScanHistory.port == PORT
            )
        ).scalar_one()

        history_delta = current_count - baseline_count

        print("\nTEST 5: VERIFY CONCURRENCY PROTECTION")

        print("TASK STATUS:", task.status)
        print("EXECUTION ATTEMPTS:", task.attempts)
        print("NEW SCAN HISTORY RECORDS:", history_delta)
        print("LAST ERROR:", task.last_error)

        if (
            task.status == "SUCCEEDED"
            and task.attempts == 1
            and history_delta == 1
        ):
            print("\nMULTI-WORKER DUPLICATE-DELIVERY TEST: SUCCESS")
            print("ONLY ONE EXECUTION WAS COMMITTED.")

        else:
            print("\nMULTI-WORKER TEST: NEEDS INVESTIGATION")

    finally:
        db.close()


if __name__ == "__main__":
    main()
