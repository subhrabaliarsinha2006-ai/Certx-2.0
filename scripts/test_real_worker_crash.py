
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
                "Stop here and investigate existing messages."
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


def start_test_worker(pause_seconds):
    worker_env = os.environ.copy()

    worker_env["CERTX_TASK_LEASE_SECONDS"] = "10"
    worker_env["CERTX_TEST_PAUSE_AFTER_CLAIM_SECONDS"] = str(
        pause_seconds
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
    worker1 = None
    worker2 = None

    print("\nTEST 1: CHECK RABBITMQ QUEUE")

    check_queue_is_empty()

    print("\nTEST 2: CREATE REAL CRASH TEST TASK")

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
        print("\nTEST 3: START FIRST WORKER PROCESS")

        worker1 = start_test_worker(60)

        print("WORKER 1 PROCESS ID:", worker1.pid)

        print("\nTEST 4: PUBLISH TASK")

        publish_initial_event(task_id)

        deadline = time.monotonic() + 30
        claimed = False

        while time.monotonic() < deadline:
            if worker1.poll() is not None:
                raise RuntimeError(
                    "First worker exited unexpectedly."
                )

            task = get_task(task_id)

            if (
                task.status == "RUNNING"
                and task.locked_by is not None
            ):
                claimed = True

                print("TASK CLAIMED BY:", task.locked_by)
                print("TASK STATUS:", task.status)
                print("EXECUTION ATTEMPTS:", task.attempts)

                break

            time.sleep(0.5)

        if not claimed:
            raise RuntimeError(
                "Worker did not claim the task within 30 seconds."
            )

        print("\nTEST 5: FORCEFULLY TERMINATE WORKER 1")

        worker1_output = stop_worker(worker1)

        print("WORKER 1 TERMINATED.")
        print("\nWORKER 1 LOGS:")
        print(worker1_output)

        print("\nTEST 6: WAIT FOR LEASE EXPIRATION")

        time.sleep(12)

        task = get_task(task_id)
        now = datetime.now(timezone.utc)

        lease_expired = (
            task.locked_until is not None
            and task.locked_until <= now
        )

        print("TASK STATUS:", task.status)
        print("LOCKED BY:", task.locked_by)
        print("LEASE EXPIRED:", lease_expired)

        if not (
            task.status == "RUNNING"
            and lease_expired
        ):
            raise RuntimeError(
                "Expected an expired RUNNING task."
            )

        print("\nTEST 7: START SECOND WORKER")

        worker2 = start_test_worker(0)

        print("WORKER 2 PROCESS ID:", worker2.pid)

        print("\nTEST 8: WAIT FOR RECOVERY AND RETRY")

        deadline = time.monotonic() + 60

        while time.monotonic() < deadline:
            task = get_task(task_id)

            if task.status in (
                "SUCCEEDED",
                "FAILED",
                "CANCELLED",
            ):
                break

            if worker2.poll() is not None:
                raise RuntimeError(
                    "Second worker exited unexpectedly."
                )

            time.sleep(1)

        task = get_task(task_id)

        print("\nFINAL TASK STATUS:", task.status)
        print("EXECUTION ATTEMPTS:", task.attempts)
        print("LAST ERROR:", task.last_error)

        if (
            task.status == "SUCCEEDED"
            and task.attempts == 2
        ):
            print("\nREAL WORKER CRASH TEST: SUCCESS")
            print("FIRST WORKER WAS TERMINATED.")
            print("THE UNACKNOWLEDGED MESSAGE WAS REDELIVERED.")
            print("SECOND WORKER COMPLETED THE TASK.")
        else:
            print("\nREAL WORKER CRASH TEST: FAILED OR INCOMPLETE")

        if task.status == "SUCCEEDED":
            time.sleep(2)

        print("\nWORKER 2 LOGS:")

        worker2_output = stop_worker(worker2)
        worker2 = None

        print(worker2_output)

    finally:
        if worker1 is not None and worker1.poll() is None:
            stop_worker(worker1)

        if worker2 is not None and worker2.poll() is None:
            stop_worker(worker2)


if __name__ == "__main__":
    main()
