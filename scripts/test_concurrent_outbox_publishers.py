
import sys
import json
import subprocess
import time

from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pika

from dotenv import load_dotenv
from sqlalchemy import select

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.services.task_queue_service import enqueue_monitoring_task
from certx.services.outbox_publisher import (
    create_rabbitmq_connection,
    publish_pending_events,
    QUEUE_NAME
)


PUBLISHER_COUNT = 2
TASK_COUNT = 20


def run_publisher_process():

    print(
        "PUBLISHER PROCESS FINISHED:",
        publish_pending_events(),
        flush=True
    )


def main():

    db = SessionLocal()

    connection = None
    channel = None

    processes = []
    task_ids = []
    event_ids = []
    expected_keys = set()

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
                "No test tasks were created."
            )

        print("RABBITMQ QUEUE: EMPTY")

        print("\nTEST 2: CHECK EXISTING OUTBOX EVENTS")

        existing_events = db.execute(
            select(OutboxEvent.id).where(
                OutboxEvent.status == "PENDING"
            )
        ).scalars().all()

        if existing_events:
            raise RuntimeError(
                "Existing pending events found: "
                f"{existing_events}. "
                "No test tasks were created."
            )

        print("NO EXISTING PENDING EVENTS FOUND")

        print("\nTEST 3: CREATE TEST TASKS")

        for index in range(TASK_COUNT):

            result = enqueue_monitoring_task(
                db=db,
                hostname=(
                    f"concurrent-publisher-{index}.example"
                ),
                port=443
            )

            task_ids.append(result["task_id"])
            event_ids.append(result["event_id"])

        db.expire_all()

        for event_id in event_ids:

            event = db.get(OutboxEvent, event_id)

            if event is None:
                raise AssertionError(
                    f"Event {event_id} was not found."
                )

            expected_keys.add(event.event_key)

            if event.status != "PENDING":
                raise AssertionError(
                    f"Event {event_id} is not PENDING."
                )

        print("TASKS CREATED:", len(task_ids))
        print("OUTBOX EVENTS CREATED:", len(event_ids))

        print("\nTEST 4: START TWO PUBLISHER PROCESSES")

        script_path = Path(__file__).resolve()

        for index in range(PUBLISHER_COUNT):

            process = subprocess.Popen(
                [
                    sys.executable,
                    str(script_path),
                    "--publisher-worker"
                ],
                cwd=str(PROJECT_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True
            )

            processes.append(process)

            print(
                f"PUBLISHER {index + 1} STARTED "
                f"WITH PID {process.pid}"
            )

        print("\nTEST 5: WAIT FOR BOTH PUBLISHERS")

        for index, process in enumerate(processes):

            output, _ = process.communicate(timeout=60)

            print(
                f"\nPUBLISHER {index + 1} OUTPUT:"
            )

            print(output)

            if process.returncode != 0:
                raise RuntimeError(
                    f"Publisher {index + 1} exited "
                    f"with code {process.returncode}."
                )

        print("BOTH PUBLISHER PROCESSES FINISHED")

        print("\nTEST 6: VERIFY DATABASE EVENTS")

        db.expire_all()

        final_events = db.execute(
            select(OutboxEvent).where(
                OutboxEvent.id.in_(event_ids)
            )
        ).scalars().all()

        if len(final_events) != TASK_COUNT:
            raise AssertionError(
                "Not all test events were found."
            )

        for event in final_events:

            if event.status != "PUBLISHED":
                raise AssertionError(
                    f"Event {event.id} status is "
                    f"{event.status}, not PUBLISHED."
                )

        print("ALL EVENTS MARKED PUBLISHED:", len(final_events))

        print("\nTEST 7: VERIFY RABBITMQ MESSAGE UNIQUENESS")

        received_keys = []

        while True:

            method, properties, body = channel.basic_get(
                queue=QUEUE_NAME,
                auto_ack=False
            )

            if method is None:
                break

            message_key = properties.message_id

            if message_key not in expected_keys:

                channel.basic_nack(
                    delivery_tag=method.delivery_tag,
                    requeue=True
                )

                raise AssertionError(
                    "Unexpected RabbitMQ message found: "
                    f"{message_key}"
                )

            message = json.loads(body.decode("utf-8"))

            if message["task_id"] not in task_ids:

                channel.basic_nack(
                    delivery_tag=method.delivery_tag,
                    requeue=True
                )

                raise AssertionError(
                    "Unexpected task ID in RabbitMQ message."
                )

            received_keys.append(message_key)

            channel.basic_ack(
                delivery_tag=method.delivery_tag
            )

        if len(received_keys) != TASK_COUNT:
            raise AssertionError(
                f"Expected {TASK_COUNT} messages, "
                f"received {len(received_keys)}."
            )

        if len(set(received_keys)) != TASK_COUNT:
            raise AssertionError(
                "Duplicate event messages detected."
            )

        if set(received_keys) != expected_keys:
            raise AssertionError(
                "Received message IDs do not match "
                "the created events."
            )

        print("MESSAGES RECEIVED:", len(received_keys))
        print("UNIQUE MESSAGE IDs:", len(set(received_keys)))
        print("DUPLICATE MESSAGES: 0")
        print("MESSAGE ACKNOWLEDGEMENTS: COMPLETE")

        print("\nCONCURRENT OUTBOX PUBLISHER TEST: SUCCESS")
        print("TWO PUBLISHERS RAN AS SEPARATE PROCESSES.")
        print("ALL TEST EVENTS WERE PUBLISHED.")
        print("NO DUPLICATE MESSAGES WERE DETECTED.")

    finally:

        for process in processes:

            if process.poll() is None:

                process.terminate()

                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

        if channel is not None and channel.is_open:

            if expected_keys:

                while True:

                    method, properties, body = channel.basic_get(
                        queue=QUEUE_NAME,
                        auto_ack=False
                    )

                    if method is None:
                        break

                    if properties.message_id in expected_keys:

                        channel.basic_ack(
                            delivery_tag=method.delivery_tag
                        )

                    else:

                        channel.basic_nack(
                            delivery_tag=method.delivery_tag,
                            requeue=True
                        )

                        break

            channel.close()

        if connection is not None and connection.is_open:
            connection.close()

        if task_ids:

            db.query(MonitoringTask).filter(
                MonitoringTask.id.in_(task_ids)
            ).delete(synchronize_session=False)

            db.commit()

            print("\nTEST DATABASE CLEANUP: COMPLETE")

        db.close()


if __name__ == "__main__":

    if (
        len(sys.argv) > 1
        and sys.argv[1] == "--publisher-worker"
    ):

        run_publisher_process()

    else:

        main()
