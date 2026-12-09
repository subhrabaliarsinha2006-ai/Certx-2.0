
import os
import sys
import re
import json
import time
import subprocess

from pathlib import Path
from collections import Counter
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
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    publish_pending_events,
    QUEUE_NAME,
)


WORKER_COUNT = 3
TASK_COUNT = 12
HOSTNAME = "www.python.org"
PORT = 443
MAX_WAIT_SECONDS = 180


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
        blocked_connection_timeout=30,
        connection_attempts=3,
        retry_delay=2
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


def check_existing_pending_events():

    db = SessionLocal()

    try:

        now = datetime.now(timezone.utc)

        pending = db.execute(
            select(
                OutboxEvent.id,
                OutboxEvent.monitoring_task_id
            ).where(
                OutboxEvent.status == "PENDING",
                OutboxEvent.available_at <= now,
                OutboxEvent.attempts < 10
            )
        ).all()

        if pending:

            print("EXISTING DUE PENDING EVENTS:")

            for event in pending:
                print(
                    "EVENT:", event.id,
                    "TASK:", event.monitoring_task_id
                )

            raise RuntimeError(
                "Existing pending events found. "
                "Investigate before benchmarking."
            )

    finally:

        db.close()


def get_task_results(task_ids):

    db = SessionLocal()

    try:

        return db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id.in_(task_ids)
            ).order_by(MonitoringTask.id)
        ).scalars().all()

    finally:

        db.close()


def start_worker():

    worker_env = os.environ.copy()

    worker_env["CERTX_TASK_LEASE_SECONDS"] = "120"

    worker_env["CERTX_TEST_PAUSE_AFTER_CLAIM_SECONDS"] = "0"

    worker_env["PYTHONUNBUFFERED"] = "1"

    return subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-m",
            "certx.workers.monitoring_worker"
        ],
        cwd=str(PROJECT_ROOT),
        env=worker_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )


def stop_worker(worker):

    if worker is None:
        return ""

    if worker.poll() is None:
        worker.terminate()

    try:

        output, _ = worker.communicate(
            timeout=10
        )

    except subprocess.TimeoutExpired:

        worker.kill()

        output, _ = worker.communicate(
            timeout=5
        )

    return output


def extract_worker_distribution(worker_logs):

    distribution = Counter()

    pattern = re.compile(
        r"WORKER (certx-worker-[a-f0-9]+): "
        r"TASK (\d+) SUCCEEDED"
    )

    for logs in worker_logs:

        for match in pattern.finditer(logs):

            worker_id = match.group(1)
            task_id = int(match.group(2))

            distribution[worker_id] += 1

    return distribution


def main():

    workers = []
    task_ids = []
    worker_logs = []

    benchmark_start = None

    print("\nTEST 1: CHECK RABBITMQ")

    queue_count = get_queue_count()

    print("READY MESSAGE COUNT:", queue_count)

    if queue_count != 0:

        raise RuntimeError(
            "RabbitMQ queue is not empty. "
            "Stop and investigate."
        )

    print("\nTEST 2: CHECK EXISTING OUTBOX EVENTS")

    check_existing_pending_events()

    print("NO EXISTING DUE PENDING EVENTS")

    try:

        print("\nTEST 3: CREATE BENCHMARK TASKS")

        db = SessionLocal()

        try:

            for index in range(TASK_COUNT):

                result = enqueue_monitoring_task(
                    db=db,
                    hostname=HOSTNAME,
                    port=PORT,
                    monitored_domain_id=None,
                    max_attempts=1
                )

                task_id = result["task_id"]

                task_ids.append(task_id)

                print(
                    f"TASK {index + 1}: "
                    f"ID={task_id}, "
                    f"STATUS={result['status']}"
                )

        finally:

            db.close()

        print("\nTOTAL TASKS CREATED:", len(task_ids))

        print("\nTEST 4: START INDEPENDENT WORKERS")

        for index in range(WORKER_COUNT):

            worker = start_worker()

            workers.append(worker)

            print(
                f"WORKER {index + 1} STARTED. "
                f"PID={worker.pid}"
            )

            time.sleep(0.5)

        time.sleep(2)

        for index, worker in enumerate(workers):

            if worker.poll() is not None:

                raise RuntimeError(
                    f"Worker {index + 1} exited unexpectedly."
                )

        print("\nALL WORKER PROCESSES ARE RUNNING")

        print("\nTEST 5: PUBLISH TASKS THROUGH OUTBOX")

        benchmark_start = time.perf_counter()

        published_count = publish_pending_events()

        print("EVENTS PUBLISHED:", published_count)

        if published_count != TASK_COUNT:

            raise RuntimeError(
                "Unexpected number of published events."
            )

        print(
            "RABBITMQ READY MESSAGE COUNT:",
            get_queue_count()
        )

        print("\nTEST 6: WAIT FOR TASK COMPLETION")

        deadline = time.monotonic() + MAX_WAIT_SECONDS

        while time.monotonic() < deadline:

            tasks = get_task_results(task_ids)

            completed = sum(
                task.status == "SUCCEEDED"
                for task in tasks
            )

            failed = sum(
                task.status in ("FAILED", "CANCELLED")
                for task in tasks
            )

            print(
                f"PROGRESS: {completed}/{TASK_COUNT} "
                f"SUCCEEDED, {failed} FAILED",
                flush=True
            )

            if completed + failed == TASK_COUNT:
                break

            for index, worker in enumerate(workers):

                if worker.poll() is not None:

                    raise RuntimeError(
                        f"Worker {index + 1} exited unexpectedly."
                    )

            time.sleep(2)

        else:

            raise TimeoutError(
                "Benchmark exceeded its 180-second limit."
            )

        time.sleep(2)

        elapsed = (
            time.perf_counter() - benchmark_start
        )

        print("\nTEST 7: STOP WORKERS")

        for worker in workers:

            logs = stop_worker(worker)

            worker_logs.append(logs)

        workers.clear()

        for index, logs in enumerate(worker_logs):

            print(
                f"\nWORKER {index + 1} LOGS:"
            )

            print(logs)

        print("\nTEST 8: VERIFY DATABASE RESULTS")

        tasks = get_task_results(task_ids)

        successful = [
            task for task in tasks
            if task.status == "SUCCEEDED"
        ]

        failed = [
            task for task in tasks
            if task.status != "SUCCEEDED"
        ]

        attempts = sum(
            task.attempts for task in tasks
        )

        distribution = extract_worker_distribution(
            worker_logs
        )

        total_processed = sum(
            distribution.values()
        )

        print("\nBENCHMARK RESULTS")

        print("TOTAL TASKS:", TASK_COUNT)
        print("SUCCESSFUL TASKS:", len(successful))
        print("UNSUCCESSFUL TASKS:", len(failed))
        print("TOTAL EXECUTION ATTEMPTS:", attempts)
        print("DISTINCT WORKERS:", len(distribution))
        print("TOTAL TIME:", round(elapsed, 3), "seconds")

        if elapsed > 0:

            throughput = len(successful) / elapsed

            print(
                "THROUGHPUT:",
                round(throughput, 3),
                "tasks/second"
            )

        print("\nWORKER DISTRIBUTION")

        for worker_id, count in distribution.items():

            print(
                worker_id,
                "COMPLETED",
                count,
                "TASKS"
            )

        print("\nINDIVIDUAL TASK RESULTS")

        for task in tasks:

            print(
                f"TASK={task.id} "
                f"STATUS={task.status} "
                f"ATTEMPTS={task.attempts}"
            )

        if total_processed != len(successful):

            raise RuntimeError(
                "Worker logs and database completion "
                "counts do not match."
            )

        if len(successful) != TASK_COUNT:

            raise RuntimeError(
                "Not all benchmark tasks succeeded."
            )

        if len(distribution) < 2:

            raise RuntimeError(
                "Fewer than two distinct workers "
                "completed tasks. Parallel distribution "
                "was not sufficiently demonstrated."
            )

        if any(task.attempts != 1 for task in tasks):

            raise RuntimeError(
                "At least one task required multiple attempts."
            )

        if get_queue_count() != 0:

            raise RuntimeError(
                "RabbitMQ still has unacknowledged-to-worker "
                "ready messages."
            )

        print("\nDISTRIBUTED WORKER BENCHMARK: SUCCESS")
        print("ALL TASKS SUCCEEDED.")
        print("MULTIPLE INDEPENDENT WORKERS PROCESSED TASKS.")
        print("NO TASK REQUIRED A RETRY.")
        print("WORKER DISTRIBUTION WAS VERIFIED.")
        print("RABBITMQ READY QUEUE IS EMPTY.")

        print(
            "\nBENCHMARK TASK RECORDS HAVE BEEN "
            "RETAINED IN POSTGRESQL FOR INSPECTION."
        )

    finally:

        for worker in workers:

            if worker.poll() is None:

                stop_worker(worker)


if __name__ == "__main__":

    main()
