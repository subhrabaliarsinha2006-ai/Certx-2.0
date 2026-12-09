
import sys
import uuid

from datetime import timedelta
from pathlib import Path

from sqlalchemy import select, func

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.scan_history import ScanHistory
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.workers.monitoring_worker import (
    save_successful_scan,
    save_failed_scan,
    utc_now,
)


def main():
    worker_a = "certx-test-worker-A"
    worker_b = "certx-test-worker-B"

    hostname = (
        "stale-ownership-"
        + uuid.uuid4().hex[:12]
        + ".example.com"
    )

    print("\nTEST 1: CREATE OWNERSHIP TEST TASK")

    db = SessionLocal()

    try:
        result = enqueue_monitoring_task(
            db=db,
            hostname=hostname,
            port=443,
            monitored_domain_id=None,
            max_attempts=5,
        )

        task_id = result["task_id"]

    finally:
        db.close()

    print("TASK ID:", task_id)
    print("HOSTNAME:", hostname)

    try:
        print("\nTEST 2: SIMULATE WORKER B TAKING OWNERSHIP")

        db = SessionLocal()

        try:
            with db.begin():
                task = db.execute(
                    select(MonitoringTask)
                    .where(MonitoringTask.id == task_id)
                    .with_for_update()
                ).scalar_one()

                task.status = "RUNNING"
                task.attempts = 2
                task.locked_by = worker_b
                task.locked_until = (
                    utc_now() + timedelta(minutes=2)
                )
                task.updated_at = utc_now()

        finally:
            db.close()

        print("CURRENT OWNER:", worker_b)
        print("TASK STATUS: RUNNING")
        print("EXECUTION ATTEMPTS: 2")

        print("\nTEST 3: OLD WORKER A TRIES TO SAVE SUCCESS")

        task_data = {
            "id": task_id,
            "hostname": hostname,
            "port": 443,
            "monitored_domain_id": None,
            "attempts": 1,
        }

        stale_success = save_successful_scan(
            task_data,
            worker_a,
            {},
            {},
        )

        print("STALE SUCCESS ACCEPTED:", stale_success)

        if stale_success is not False:
            raise RuntimeError(
                "SECURITY FAILURE: stale success was accepted."
            )

        print("\nTEST 4: OLD WORKER A TRIES TO SAVE FAILURE")

        stale_failure = save_failed_scan(
            task_id,
            worker_a,
            RuntimeError("Simulated stale worker failure"),
        )

        print("STALE FAILURE ACCEPTED:", stale_failure)

        if stale_failure is not False:
            raise RuntimeError(
                "SECURITY FAILURE: stale failure was accepted."
            )

        print("\nTEST 5: VERIFY WORKER B STILL OWNS TASK")

        db = SessionLocal()

        try:
            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
            ).scalar_one()

            history_count = db.execute(
                select(func.count())
                .select_from(ScanHistory)
                .where(ScanHistory.hostname == hostname)
            ).scalar_one()

            print("FINAL TASK STATUS:", task.status)
            print("FINAL OWNER:", task.locked_by)
            print("FINAL ATTEMPTS:", task.attempts)
            print("SCAN HISTORY RECORDS:", history_count)

            if (
                task.status != "RUNNING"
                or task.locked_by != worker_b
                or task.attempts != 2
                or history_count != 0
            ):
                raise RuntimeError(
                    "OWNERSHIP SAFETY TEST FAILED."
                )

        finally:
            db.close()

        print("\nWORKER OWNERSHIP SAFETY TEST: SUCCESS")
        print("STALE SUCCESS WRITE WAS REJECTED.")
        print("STALE FAILURE WRITE WAS REJECTED.")
        print("WORKER B OWNERSHIP WAS PRESERVED.")
        print("NO UNAUTHORIZED SCAN HISTORY WAS CREATED.")

    finally:
        db = SessionLocal()

        try:
            with db.begin():
                task = db.execute(
                    select(MonitoringTask)
                    .where(MonitoringTask.id == task_id)
                    .with_for_update()
                ).scalar_one_or_none()

                if task is not None:
                    task.status = "CANCELLED"
                    task.locked_by = None
                    task.locked_until = None
                    task.completed_at = utc_now()
                    task.updated_at = utc_now()

        finally:
            db.close()


if __name__ == "__main__":
    main()
