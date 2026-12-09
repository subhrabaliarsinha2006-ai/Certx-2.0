
import os
import sys
import time
import json
import subprocess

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

LEASE_SECONDS = 10
TASK_PAUSE_SECONDS = 25
TEST_TIMEOUT_SECONDS = 90


def create_connection():
    credentials = pika.PlainCredentials(
        os.getenv("RABBITMQ_DEFAULT_USER"),
        os.getenv("RABBITMQ_DEFAULT_PASS"),
    )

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

        queue = channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True,
        )

        message_count = queue.method.message_count

        print("RABBITMQ READY MESSAGE COUNT:", message_count)

        if message_count != 0:
            raise RuntimeError(
                "RabbitMQ queue is not empty. "
                "Stop and investigate existing messages."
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


def publish_initial_event(task_id):
    connection = create_connection()

    try:
        channel = connection.channel()

        queue = channel.queue_declare(
            queue=QUEUE_NAME,
            passive=True,
        )

        if queue.method.message_count != 0:
            raise RuntimeError(
                "RabbitMQ queue became non-empty before publishing."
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
                        "Initial outbox event not found."
                    )

                channel.basic_publish(
                    exchange="",
                    routing_key=QUEUE_NAME,
                    body=json.dumps(event.payload).encode("utf-8"),
                    properties=pika.BasicProperties(
                        content_type="application/json",
                        delivery_mode=2,
                        message_id=event.event_key,
                        type=event.event_type,
                    ),
                    mandatory=True,
                )

                event.status = "PUBLISHED"
                event.published_at = datetime.now(timezone.utc)

        finally:
            db.close()

    finally:
        connection.close()


def start_test_worker():
    worker_env = os.environ.copy()

    worker_env["CERTX_TASK_LEASE_SECONDS"] = str(LEASE_SECONDS)
    worker_env["CERTX_TEST_PAUSE_AFTER_CLAIM_SECONDS"] = str(
        TASK_PAUSE_SECONDS
    )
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

    print("\nTEST 2: CREATE HEARTBEAT TEST TASK")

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

    finally:
        db.close()

    print("TASK ID:", task_id)

    try:
        print("\nTEST 3: START WORKER")

        worker = start_test_worker()

        print("WORKER PROCESS ID:", worker.pid)

        print("\nTEST 4: PUBLISH TASK")

        publish_initial_event(task_id)

        deadline = time.monotonic() + 30
        claimed = False

        while time.monotonic() < deadline:
            if worker.poll() is not None:
                raise RuntimeError(
                    "Worker exited unexpectedly."
                )

            task = get_task(task_id)

            if (
                task.status == "RUNNING"
                and task.locked_by is not None
                and task.locked_until is not None
            ):
                claimed = True
                original_lease = task.locked_until

                print("TASK CLAIMED BY:", task.locked_by)
                print("TASK STATUS:", task.status)
                print("ORIGINAL LEASE:", original_lease)

                break

            time.sleep(0.5)

        if not claimed:
            raise RuntimeError(
                "Worker did not claim the task."
            )

        print("\nTEST 5: MONITOR HEARTBEAT RENEWALS")

        renewed_lease = False
        checked_after_original_expiry = False

        monitoring_start = time.monotonic()

        while (
            time.monotonic() - monitoring_start
            < TEST_TIMEOUT_SECONDS
        ):
            if worker.poll() is not None:
                raise RuntimeError(
                    "Worker exited unexpectedly during the test."
                )

            task = get_task(task_id)
            now = datetime.now(timezone.utc)

            if task.locked_until is not None:
                if task.locked_until > original_lease:
                    renewed_lease = True

                if (
                    time.monotonic() - monitoring_start >= 12
                    and task.status == "RUNNING"
                    and task.locked_until > now
                ):
                    checked_after_original_expiry = True

            if task.status == "SUCCEEDED":
                break

            if task.status in ("FAILED", "CANCELLED"):
                raise RuntimeError(
                    f"Task reached unexpected status: {task.status}"
                )

            time.sleep(0.5)

        task = get_task(task_id)

        print("\nHEARTBEAT TEST RESULTS")
        print("TASK STATUS:", task.status)
        print("ORIGINAL LEASE:", original_lease)
        print("FINAL LEASE:", task.locked_until)
        print("LEASE WAS EXTENDED:", renewed_lease)
        print(
            "TASK REMAINED ACTIVE AFTER ORIGINAL EXPIRY:",
            checked_after_original_expiry,
        )
        print("EXECUTION ATTEMPTS:", task.attempts)

        if not renewed_lease:
            raise RuntimeError(
                "Heartbeat did not extend the task lease."
            )

        if not checked_after_original_expiry:
            raise RuntimeError(
                "Task was not verified active beyond its original lease."
            )

        if task.status != "SUCCEEDED":
            raise RuntimeError(
                "Task did not complete successfully."
            )

        if task.attempts != 1:
            raise RuntimeError(
                "Unexpected execution attempt count."
            )

        print("\nWORKER HEARTBEAT TEST: SUCCESS")
        print("LEASE RENEWAL VERIFIED.")
        print("TASK SURVIVED BEYOND ITS ORIGINAL LEASE.")
        print("TASK COMPLETED WITHOUT A RETRY.")

    finally:
        if worker is not None:
            print("\nWORKER LOGS:")
            print(stop_worker(worker))


if __name__ == "__main__":
    main()
