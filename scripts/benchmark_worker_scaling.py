
import os
import sys
import re
import csv
import json
import time
import argparse
import subprocess
import statistics

from pathlib import Path
from collections import Counter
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
from certx.services.outbox_publisher import (
    publish_pending_events,
    QUEUE_NAME,
)

HOSTNAME = "www.python.org"
PORT = 443
MAX_WAIT_SECONDS = 180
POLL_INTERVAL_SECONDS = 0.1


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


def check_pending_events():

    db = SessionLocal()

    try:

        now = datetime.now(timezone.utc)

        events = db.execute(
            select(OutboxEvent.id).where(
                OutboxEvent.status == "PENDING",
                OutboxEvent.available_at <= now,
                OutboxEvent.attempts < 10
            )
        ).all()

        if events:
            raise RuntimeError(
                "Existing due pending outbox events found. "
                "Investigate before benchmarking."
            )

    finally:

        db.close()


def create_tasks(task_count):

    task_ids = []

    db = SessionLocal()

    try:

        for index in range(task_count):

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
                f"ID={task_id}, STATUS={result['status']}"
            )

    finally:

        db.close()

    return task_ids


def get_tasks(task_ids):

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

        output, _ = worker.communicate(timeout=10)

    except subprocess.TimeoutExpired:

        worker.kill()
        output, _ = worker.communicate(timeout=5)

    return output


def calculate_distribution(logs):

    distribution = Counter()

    pattern = re.compile(
        r"WORKER (certx-worker-[a-f0-9]+): "
        r"TASK (\d+) SUCCEEDED"
    )

    for output in logs:

        for match in pattern.finditer(output):
            distribution[match.group(1)] += 1

    return distribution


def run_trial(worker_count, trial_number, task_count):

    workers = []
    logs = []
    task_ids = []

    print("\n" + "=" * 60)
    print("WORKER SCALING TRIAL")
    print("TRIAL:", trial_number)
    print("WORKERS:", worker_count)
    print("TASKS:", task_count)
    print("=" * 60)

    try:

        print("\nTEST 1: CHECK RABBITMQ")

        queue_count = get_queue_count()

        print("READY MESSAGE COUNT:", queue_count)

        if queue_count != 0:
            raise RuntimeError(
                "RabbitMQ queue is not empty."
            )

        print("\nTEST 2: CHECK OUTBOX")

        check_pending_events()

        print("NO EXISTING DUE PENDING EVENTS")

        print("\nTEST 3: CREATE TASKS")

        task_ids = create_tasks(task_count)

        print("TOTAL TASKS CREATED:", len(task_ids))

        print("\nTEST 4: START WORKERS")

        for index in range(worker_count):

            worker = start_worker()
            workers.append(worker)

            print(
                f"WORKER {index + 1} STARTED. "
                f"PID={worker.pid}"
            )

        time.sleep(3)

        for index, worker in enumerate(workers):

            if worker.poll() is not None:
                raise RuntimeError(
                    f"Worker {index + 1} exited unexpectedly."
                )

        print("\nALL WORKERS ARE RUNNING")

        print("\nTEST 5: PUBLISH TASKS")

        benchmark_start = time.perf_counter()

        published = publish_pending_events()

        print("EVENTS PUBLISHED:", published)

        if published != task_count:
            raise RuntimeError(
                "Published event count does not match task count."
            )

        print("\nTEST 6: WAIT FOR COMPLETION")

        deadline = time.monotonic() + MAX_WAIT_SECONDS

        last_reported_progress = -1

        while time.monotonic() < deadline:

            tasks = get_tasks(task_ids)

            succeeded = sum(
                task.status == "SUCCEEDED"
                for task in tasks
            )

            failed = sum(
                task.status in ("FAILED", "CANCELLED")
                for task in tasks
            )

            progress = succeeded + failed

            if progress != last_reported_progress:

                print(
                    f"PROGRESS: {succeeded}/{task_count} "
                    f"SUCCEEDED, {failed} FAILED",
                    flush=True
                )

                last_reported_progress = progress

            if progress == task_count:
                break

            for index, worker in enumerate(workers):

                if worker.poll() is not None:
                    raise RuntimeError(
                        f"Worker {index + 1} exited unexpectedly."
                    )

            time.sleep(POLL_INTERVAL_SECONDS)

        else:

            raise TimeoutError(
                "Benchmark exceeded maximum runtime."
            )

        elapsed = time.perf_counter() - benchmark_start

        print("\nTEST 7: STOP WORKERS")

        for worker in workers:
            logs.append(stop_worker(worker))

        workers.clear()

        print("\nTEST 8: CALCULATE RESULTS")

        tasks = get_tasks(task_ids)

        succeeded = [
            task for task in tasks
            if task.status == "SUCCEEDED"
        ]

        failed = [
            task for task in tasks
            if task.status != "SUCCEEDED"
        ]

        distribution = calculate_distribution(logs)

        logged_completions = sum(distribution.values())

        throughput = (
            len(succeeded) / elapsed
            if elapsed > 0 else 0
        )

        print("\nFINAL RESULTS")

        print("TRIAL:", trial_number)
        print("WORKERS CONFIGURED:", worker_count)
        print("TASKS CREATED:", len(task_ids))
        print("TASKS SUCCEEDED:", len(succeeded))
        print("TASKS FAILED:", len(failed))
        print("DISTINCT WORKERS USED:", len(distribution))
        print("LOGGED COMPLETIONS:", logged_completions)
        print("TOTAL TIME:", round(elapsed, 3), "seconds")
        print(
            "THROUGHPUT:",
            round(throughput, 3),
            "tasks/second"
        )

        print("\nWORKER DISTRIBUTION")

        for worker_id, count in distribution.items():
            print(worker_id, "COMPLETED", count, "TASKS")

        if len(succeeded) != task_count:
            raise RuntimeError(
                "Not all tasks succeeded."
            )

        if logged_completions != len(succeeded):
            raise RuntimeError(
                "Worker logs do not match database results."
            )

        if len(distribution) > worker_count:
            raise RuntimeError(
                "Unexpected worker count in logs."
            )

        if any(task.attempts != 1 for task in tasks):
            raise RuntimeError(
                "Unexpected task retries detected."
            )

        if get_queue_count() != 0:
            raise RuntimeError(
                "RabbitMQ still contains ready messages."
            )

        check_pending_events()

        print("\nWORKER SCALING TRIAL: SUCCESS")

        return {
            "trial": trial_number,
            "workers": worker_count,
            "tasks": len(succeeded),
            "failed": len(failed),
            "used_workers": len(distribution),
            "seconds": elapsed,
            "throughput": throughput,
            "worker_distribution": dict(distribution)
        }

    finally:

        for worker in workers:

            if worker.poll() is None:
                stop_worker(worker)


def save_results(results):

    output_directory = (
        PROJECT_ROOT / "docs" / "benchmarks"
    )

    output_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    output_file = (
        output_directory /
        f"worker_scaling_{timestamp}.csv"
    )

    fieldnames = [
        "trial",
        "workers",
        "tasks",
        "failed",
        "used_workers",
        "seconds",
        "throughput",
        "worker_distribution"
    ]

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for result in results:

            row = result.copy()

            row["worker_distribution"] = json.dumps(
                row["worker_distribution"]
            )

            row["seconds"] = round(
                row["seconds"], 4
            )

            row["throughput"] = round(
                row["throughput"], 4
            )

            writer.writerow(row)

    return output_file


def print_summary(results):

    print("\n" + "=" * 75)
    print("WORKER SCALING SUMMARY")
    print("=" * 75)

    summaries = {}

    for worker_count in [1, 2, 3, 4]:

        group = [
            result for result in results
            if result["workers"] == worker_count
        ]

        throughputs = [
            result["throughput"]
            for result in group
        ]

        times = [
            result["seconds"]
            for result in group
        ]

        median_throughput = statistics.median(
            throughputs
        )

        median_time = statistics.median(times)

        variation = (
            statistics.pstdev(throughputs)
            if len(throughputs) > 1 else 0
        )

        summaries[worker_count] = {
            "median_throughput": median_throughput,
            "median_time": median_time,
            "std_dev": variation
        }

        print(
            f"\n{worker_count} WORKER(S)"
        )

        print(
            "MEDIAN TIME:",
            round(median_time, 3),
            "seconds"
        )

        print(
            "MEDIAN THROUGHPUT:",
            round(median_throughput, 3),
            "tasks/second"
        )

        print(
            "THROUGHPUT STANDARD DEVIATION:",
            round(variation, 3)
        )

    baseline = summaries[1]["median_throughput"]

    print("\nTHROUGHPUT IMPROVEMENT VS 1 WORKER")

    for worker_count in [1, 2, 3, 4]:

        throughput = summaries[worker_count][
            "median_throughput"
        ]

        improvement = (
            (throughput / baseline) - 1
        ) * 100

        print(
            f"{worker_count} WORKER(S): "
            f"{improvement:+.2f}%"
        )


def main():

    parser = argparse.ArgumentParser(
        description="Repeated distributed worker scaling benchmark"
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Number of trials per worker configuration"
    )

    parser.add_argument(
        "--tasks",
        type=int,
        default=30,
        help="Number of tasks per trial"
    )

    args = parser.parse_args()

    if args.trials < 1 or args.trials > 20:
        parser.error("--trials must be between 1 and 20")

    if args.tasks < 1 or args.tasks > 500:
        parser.error("--tasks must be between 1 and 500")

    print("\nREPEATED WORKER SCALING EXPERIMENT")

    print("TRIALS PER CONFIGURATION:", args.trials)
    print("TASKS PER TRIAL:", args.tasks)
    print("WORKER CONFIGURATIONS: 1, 2, 3, 4")
    print(
        "TOTAL EXPECTED TASKS:",
        args.trials * args.tasks * 4
    )

    results = []

    for trial in range(1, args.trials + 1):

        worker_counts = [1, 2, 3, 4]

        rotation = (trial - 1) % 4

        worker_counts = (
            worker_counts[rotation:] +
            worker_counts[:rotation]
        )

        for worker_count in worker_counts:

            result = run_trial(
                worker_count=worker_count,
                trial_number=trial,
                task_count=args.tasks
            )

            results.append(result)

    print_summary(results)

    output_file = save_results(results)

    print("\nCSV RESULTS SAVED:")
    print(output_file)

    print("\nALL WORKER SCALING TRIALS COMPLETED SUCCESSFULLY.")


if __name__ == "__main__":
    main()
