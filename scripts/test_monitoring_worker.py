
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import select, func

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.scan_history import ScanHistory

from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import publish_pending_events


HOSTNAME = "www.python.org"
PORT = 443


def main():
    db = SessionLocal()

    try:
        print("\nTEST 1: CREATE MONITORING TASK")

        result = enqueue_monitoring_task(
            db=db,
            hostname=HOSTNAME,
            port=PORT,
            monitored_domain_id=None,
            max_attempts=3
        )

        task_id = result["task_id"]

        print("TASK CREATED SUCCESSFULLY")
        print("TASK ID:", task_id)
        print("HOSTNAME:", result["hostname"])
        print("PORT:", result["port"])
        print("STATUS:", result["status"])

        print("\nTEST 2: PUBLISH OUTBOX EVENT")

        published = publish_pending_events()

        print("EVENTS PUBLISHED:", published)

        if published < 1:
            raise RuntimeError(
                "No outbox events were published. "
                "Check the outbox and RabbitMQ."
            )

        print("\nTEST 3: WAIT FOR WORKER EXECUTION")

        print("TASK ID:", task_id)
        print("HOSTNAME:", HOSTNAME)
        print("Check the worker terminal for completion.")

        input(
            "\nPress Enter after the worker has processed "
            "the task..."
        )

        db.expire_all()

        task = db.execute(
            select(MonitoringTask).where(
                MonitoringTask.id == task_id
            )
        ).scalar_one_or_none()

        if task is None:
            raise RuntimeError(
                "Monitoring task could not be found."
            )

        print("\nTEST 4: VERIFY TASK STATUS")

        print("TASK STATUS:", task.status)
        print("ATTEMPTS:", task.attempts)
        print("LAST ERROR:", task.last_error)

        history_count = db.execute(
            select(func.count(ScanHistory.id)).where(
                ScanHistory.hostname == HOSTNAME,
                ScanHistory.port == PORT
            )
        ).scalar_one()

        print("\nTEST 5: VERIFY SCAN HISTORY")

        print("SCAN HISTORY RECORDS:", history_count)

        if task.status == "SUCCEEDED" and history_count > 0:
            print("\nWORKER INTEGRATION TEST: SUCCESS")

        elif task.status == "RUNNING":
            print("\nTASK IS STILL RUNNING.")
            print("Check the worker terminal.")

        elif task.status == "RETRY_WAIT":
            print("\nTASK IS WAITING FOR RETRY.")
            print("LAST ERROR:", task.last_error)

        elif task.status == "FAILED":
            print("\nTASK FAILED.")
            print("LAST ERROR:", task.last_error)

        else:
            print("\nWORKER INTEGRATION TEST: NOT SUCCESSFUL")

    except Exception as error:
        print("\nINTEGRATION TEST ERROR:", error)
        raise

    finally:
        db.close()


if __name__ == "__main__":
    main()
