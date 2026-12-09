
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy.exc import IntegrityError

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task


db = SessionLocal()

created_task_id = None

try:
    print("TEST 1: Successful task enqueue")

    result = enqueue_monitoring_task(
        db=db,
        hostname="example.com",
        port=443
    )

    created_task_id = result["task_id"]

    task = db.query(MonitoringTask).filter(
        MonitoringTask.id == created_task_id
    ).first()

    event = db.query(OutboxEvent).filter(
        OutboxEvent.id == result["event_id"]
    ).first()

    assert task is not None
    assert event is not None
    assert event.monitoring_task_id == task.id
    assert event.payload["task_id"] == task.id
    assert task.status == "PENDING"
    assert event.status == "PENDING"

    print("TASK CREATION: SUCCESS")
    print("OUTBOX EVENT CREATION: SUCCESS")
    print("DATABASE PERSISTENCE: SUCCESS")
    print("TASK ID:", task.id)
    print("EVENT ID:", event.id)

    print("\nTEST 2: Transaction rollback")

    try:
        enqueue_monitoring_task(
            db=db,
            hostname="rollback-check.example",
            port=443,
            monitored_domain_id=-1
        )

        raise AssertionError(
            "Expected a foreign-key constraint failure."
        )

    except IntegrityError:
        print("DATABASE CONSTRAINT: TRIGGERED")
        print("TRANSACTION ROLLBACK: SUCCESS")

    failed_task = db.query(MonitoringTask).filter(
        MonitoringTask.hostname == "rollback-check.example"
    ).first()

    assert failed_task is None

    print("FAILED TASK PERSISTENCE: NONE")
    print("ROLLBACK VERIFICATION: SUCCESS")

finally:
    if created_task_id is not None:
        db.query(MonitoringTask).filter(
            MonitoringTask.id == created_task_id
        ).delete(synchronize_session=False)

        db.commit()

    db.close()

    print("\nTEST DATABASE CLEANUP: COMPLETE")
