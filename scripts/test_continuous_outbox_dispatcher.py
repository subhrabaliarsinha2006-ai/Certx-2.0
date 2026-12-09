
import sys
import json
import time

from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import select
from dotenv import load_dotenv

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    create_rabbitmq_connection,
    QUEUE_NAME
)


db = SessionLocal()

task_id = None
event_id = None
event_key = None
connection = None
channel = None
message_acknowledged = False

try:

    print("TEST 1: CHECK RABBITMQ QUEUE")

    connection, channel = create_rabbitmq_connection()

    queue_info = channel.queue_declare(
        queue=QUEUE_NAME,
        passive=True
    )

    if queue_info.method.message_count != 0:
        raise RuntimeError(
            "RabbitMQ queue is not empty. "
            "Stop without creating a test task."
        )

    print("RABBITMQ QUEUE: EMPTY")

    print("\nTEST 2: CHECK EXISTING PENDING EVENTS")

    pending_event = db.execute(
        select(OutboxEvent.id)
        .where(
            OutboxEvent.status == "PENDING",
            OutboxEvent.available_at
            <= datetime.now(timezone.utc)
        )
        .limit(1)
    ).scalar_one_or_none()

    if pending_event is not None:
        raise RuntimeError(
            f"Existing due pending event {pending_event}. "
            "No test task created."
        )

    print("NO OTHER DUE PENDING EVENTS FOUND")

    print("\nTEST 3: CREATE A NEW MONITORING TASK")

    result = enqueue_monitoring_task(
        db=db,
        hostname="continuous-dispatcher-test.example",
        port=443
    )

    task_id = result["task_id"]
    event_id = result["event_id"]

    db.expire_all()

    event = db.get(OutboxEvent, event_id)

    if event is None:
        raise AssertionError("Outbox event not found.")

    event_key = event.event_key

    print("TASK ID:", task_id)
    print("EVENT ID:", event_id)
    print("INITIAL EVENT STATUS:", event.status)

    print("\nTEST 4: WAIT FOR AUTOMATIC DISPATCH")

    deadline = time.monotonic() + 20

    while time.monotonic() < deadline:

        db.expire_all()

        event = db.get(OutboxEvent, event_id)

        if event is None:
            raise AssertionError("Outbox event disappeared.")

        if event.status == "PUBLISHED":
            break

        if event.status == "FAILED":
            raise AssertionError(
                f"Publisher marked event FAILED: "
                f"{event.last_error}"
            )

        time.sleep(0.5)

    else:
        raise TimeoutError(
            "Dispatcher did not publish the event "
            "within 20 seconds."
        )

    print("EVENT STATUS:", event.status)
    print("PUBLISHED TIMESTAMP:", event.published_at)

    print("\nTEST 5: VERIFY AUTOMATIC RABBITMQ DELIVERY")

    deadline = time.monotonic() + 10

    received_message = False

    while time.monotonic() < deadline:

        method, properties, body = channel.basic_get(
            queue=QUEUE_NAME,
            auto_ack=False
        )

        if method is not None:

            message = json.loads(body.decode("utf-8"))

            if properties.message_id != event_key:
                channel.basic_nack(
                    delivery_tag=method.delivery_tag,
                    requeue=True
                )

                raise AssertionError(
                    "Unexpected message received."
                )

            if message["task_id"] != task_id:
                channel.basic_nack(
                    delivery_tag=method.delivery_tag,
                    requeue=True
                )

                raise AssertionError(
                    "Task ID does not match."
                )

            if (
                message["hostname"]
                != "continuous-dispatcher-test.example"
            ):
                channel.basic_nack(
                    delivery_tag=method.delivery_tag,
                    requeue=True
                )

                raise AssertionError(
                    "Hostname does not match."
                )

            channel.basic_ack(
                delivery_tag=method.delivery_tag
            )

            message_acknowledged = True
            received_message = True

            print("MESSAGE RECEIVED: SUCCESS")
            print("MESSAGE ID VERIFICATION: SUCCESS")
            print("TASK ID VERIFICATION: SUCCESS")
            print("HOSTNAME VERIFICATION: SUCCESS")
            print("MESSAGE ACKNOWLEDGEMENT: SUCCESS")

            break

        time.sleep(0.5)

    if not received_message:
        raise TimeoutError(
            "Published message was not received "
            "from RabbitMQ."
        )

    print("\nCONTINUOUS DISPATCHER TEST: SUCCESS")
    print("TASK WAS CREATED WITHOUT MANUAL PUBLISHING.")
    print("DISPATCHER AUTOMATICALLY PUBLISHED THE EVENT.")
    print("RABBITMQ RECEIVED THE CORRECT MESSAGE.")

finally:

    if channel is not None and channel.is_open:
        channel.close()

    if connection is not None and connection.is_open:
        connection.close()

    if task_id is not None:

        db.query(MonitoringTask).filter(
            MonitoringTask.id == task_id
        ).delete(synchronize_session=False)

        db.commit()

        print("\nTEST DATABASE CLEANUP: COMPLETE")

    db.close()
