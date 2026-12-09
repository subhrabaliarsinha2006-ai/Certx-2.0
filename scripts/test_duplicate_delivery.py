
import os
import sys
import json
import time
import subprocess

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
TEST_HOSTNAME = "www.python.org"
TEST_PORT = 443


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


def check_queue_is_empty():
    connection = create_connection()

    try:
        channel = connection.channel()

        result = channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True,
        )

        count = result.method.message_count

        print("RABBITMQ READY MESSAGE COUNT:", count)

        if count != 0:
            raise RuntimeError(
                "Queue is not empty. Stop and investigate existing messages."
            )

    finally:
        connection.close()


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


def get_scan_history_count():
    db = SessionLocal()

    try:
        return db.execute(
            select(func.count(ScanHistory.id)).where(
                ScanHistory.hostname == TEST_HOSTNAME,
                ScanHistory.port == TEST_PORT,
            )
        ).scalar_one()

    finally:
        db.close()


def publish_duplicate_messages(task_id):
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
            with db.begin():
                event = db.execute(
                    select(OutboxEvent)
                    .where(
                        OutboxEvent.monitoring_task_id == task_id,
                        OutboxEvent.status == "PENDING",
                    )
                    .order_by(OutboxEvent.id)
                    .with_for_update()
                ).scalars().first()

                if event is None:
                    raise RuntimeError(
                        "Initial pending outbox event not found."
                    )

                body = json.dumps(event.payload).encode("utf-8")

                properties = pika.BasicProperties(
                    content_type="application/json",
                    delivery_mode=2,
                    message_id=event.event_key,
                    type=event.event_type,
                )

                print("\nPUBLISHING ORIGINAL MESSAGE")

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=body,
                    properties=properties,
                    mandatory=True,
                )

                print("ORIGINAL MESSAGE PUBLISHED")

                print("\nPUBLISHING DUPLICATE MESSAGE")

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=body,
                    properties=properties,
                    mandatory=True,
                )

                print("DUPLICATE MESSAGE PUBLISHED")

                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)

        finally:
            db.close()

    finally:
        connection.close()


def start_worker():
    worker_env = os.environ.copy()

    worker_env["CERTX_TASK_LEASE_SECONDS"] = "10"
    worker_env["CERTX_TEST_PAUSE_AFTER_CLAIM_SECONDS"] = "0"
    worker_env["PYTHONUNBUFFERED"] = "1"

    return subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-m",
            "certx.workers.monitoring_worker",
        ],
        cwd=str(PROJECT_ROOT),
        env=worker_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def stop_worker(worker):
    if worker is None:
        return ""

    if worker.poll() is None:
        worker.terminate()

    try:
        output, _ = worker.communicate(timeout=10)

    except subprocess.TimeoutExpired:
        worker.kill()
        output, _ = worker.communicate(timeout=5)

    return output


def main():
    worker = None

    print("\nTEST 1: CHECK RABBITMQ QUEUE")

    check_queue_is_empty()

    print("\nTEST 2: COUNT EXISTING SCAN HISTORY")

    history_before = get_scan_history_count()

    print("INITIAL SCAN HISTORY COUNT:", history_before)

    print("\nTEST 3: CREATE DUPLICATE DELIVERY TASK")

    db = SessionLocal()

    try:
        result = enqueue_monitoring_task(
            db=db,
            hostname=TEST_HOSTNAME,
            port=TEST_PORT,
            monitored_domain_id=None,
            max_attempts=3,
        )

        task_id = result["task_id"]

    finally:
        db.close()

    print("TASK ID:", task_id)
    print("HOSTNAME:", TEST_HOSTNAME)

    try:
        print("\nTEST 4: PUBLISH THE SAME MESSAGE TWICE")

        publish_duplicate_messages(task_id)

        print("\nTEST 5: START WORKER")

        worker = start_worker()

        print("WORKER PROCESS ID:", worker.pid)

        print("\nTEST 6: WAIT FOR TASK COMPLETION")

        deadline = time.monotonic() + 60

        while time.monotonic() < deadline:
            if worker.poll() is not None:
                raise RuntimeError(
                    "Worker exited unexpectedly."
                )

            task = get_task(task_id)

            if task.status in (
                "SUCCEEDED",
                "FAILED",
                "CANCELLED",
            ):
                break

            time.sleep(0.5)

        task = get_task(task_id)

        if task.status != "SUCCEEDED":
            raise RuntimeError(
                "Task did not succeed. Final status: "
                + str(task.status)
            )

        print("TASK STATUS:", task.status)
        print("EXECUTION ATTEMPTS:", task.attempts)

        print("\nTEST 7: ALLOW DUPLICATE DELIVERY TO BE CONSUMED")

        time.sleep(3)

        task = get_task(task_id)
        history_after = get_scan_history_count()

        print("FINAL TASK STATUS:", task.status)
        print("FINAL EXECUTION ATTEMPTS:", task.attempts)
        print("SCAN HISTORY BEFORE:", history_before)
        print("SCAN HISTORY AFTER:", history_after)

        history_created = history_after - history_before

        print("NEW SCAN HISTORY RECORDS:", history_created)

        print("\nTEST 8: VERIFY IDEMPOTENCY")

        if (
            task.status == "SUCCEEDED"
            and task.attempts == 1
            and history_created == 1
        ):
            print("\nDUPLICATE DELIVERY TEST: SUCCESS")
            print("ORIGINAL MESSAGE WAS PROCESSED.")
            print("DUPLICATE MESSAGE DID NOT REEXECUTE THE TASK.")
            print("ONLY ONE EXECUTION ATTEMPT WAS RECORDED.")
            print("ONLY ONE NEW SCAN HISTORY RECORD WAS CREATED.")

        else:
            raise RuntimeError(
                "DUPLICATE DELIVERY TEST FAILED. "
                "Expected SUCCEEDED, 1 attempt, and 1 new history record."
            )

    finally:
        print("\nSTOPPING TEST WORKER")

        output = stop_worker(worker)

        print("\nWORKER LOGS:")
        print(output)


if __name__ == "__main__":
    main()
