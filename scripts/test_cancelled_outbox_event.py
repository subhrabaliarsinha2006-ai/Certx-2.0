
import sys

from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

load_dotenv(PROJECT_ROOT / ".env")

from sqlalchemy import select

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    create_rabbitmq_connection,
    publish_pending_events,
    QUEUE_NAME
)


db = SessionLocal()

task_id = None
connection = None

try:

    print("TEST 1: CHECK RABBITMQ QUEUE")

    connection, channel = create_rabbitmq_connection()

    queue_info = channel.queue_declare(
        queue=QUEUE_NAME,
        passive=True
    )

    initial_messages = queue_info.method.message_count

    print("READY MESSAGE COUNT:", initial_messages)

    if initial_messages != 0:
        raise RuntimeError(
            "RabbitMQ queue is not empty. "
            "No test task was created."
        )

    channel.close()
    connection.close()

    connection = None

    print("\nTEST 2: CHECK EXISTING PENDING EVENTS")

    existing_events = db.execute(
        select(OutboxEvent.id)
        .where(
            OutboxEvent.status == "PENDING",
            OutboxEvent.available_at
            <= datetime.now(timezone.utc)
        )
    ).scalars().all()

    if existing_events:
        raise RuntimeError(
            "Other due pending events exist: "
            f"{existing_events}. "
            "No test task was created."
        )

    print("NO OTHER DUE PENDING EVENTS FOUND.")

    print("\nTEST 3: CREATE TEST TASK")

    result = enqueue_monitoring_task(
        db=db,
        hostname="cancelled-publisher-test.example",
        port=443
    )

    task_id = result["task_id"]
    event_id = result["event_id"]

    print("TASK ID:", task_id)
    print("EVENT ID:", event_id)

    print("\nTEST 4: CANCEL TASK BEFORE PUBLISHING")

    task = db.get(MonitoringTask, task_id)

    if task is None:
        raise AssertionError("Test task was not found.")

    task.status = "CANCELLED"

    db.commit()

    print("TASK STATUS:", task.status)

    print("\nTEST 5: RUN REAL OUTBOX PUBLISHER")

    published_count = publish_pending_events()

    print("PUBLISHED EVENT COUNT:", published_count)

    if published_count != 0:
        raise AssertionError(
            "Publisher unexpectedly published an event."
        )

    db.expire_all()

    event = db.get(OutboxEvent, event_id)

    if event is None:
        raise AssertionError("Outbox event was not found.")

    if event.status != "FAILED":
        raise AssertionError(
            f"Expected FAILED, received {event.status}"
        )

    if not event.last_error:
        raise AssertionError(
            "Missing cancellation explanation."
        )

    print("EVENT STATUS:", event.status)
    print("CANCELLATION REASON: PRESENT")

    print("\nTEST 6: VERIFY RABBITMQ QUEUE")

    connection, channel = create_rabbitmq_connection()

    queue_info = channel.queue_declare(
        queue=QUEUE_NAME,
        passive=True
    )

    final_messages = queue_info.method.message_count

    print("READY MESSAGE COUNT:", final_messages)

    if final_messages != 0:
        raise AssertionError(
            "A message was unexpectedly published."
        )

    print("\nCANCELLED OUTBOX EVENT TEST: SUCCESS")
    print("CANCELLED TASK WAS NOT PUBLISHED.")
    print("OUTBOX EVENT WAS MARKED FAILED.")
    print("EVENT RECORD WAS PRESERVED.")
    print("RABBITMQ QUEUE REMAINED EMPTY.")

finally:

    if connection is not None and connection.is_open:
        connection.close()

    if task_id is not None:

        db.query(MonitoringTask).filter(
            MonitoringTask.id == task_id
        ).delete(synchronize_session=False)

        db.commit()

    db.close()

    print("\nTEST DATABASE CLEANUP: COMPLETE")
