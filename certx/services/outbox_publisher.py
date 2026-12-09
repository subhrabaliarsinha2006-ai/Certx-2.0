
import json
import os
import sys

from datetime import datetime, timezone, timedelta
from pathlib import Path

import pika
from dotenv import load_dotenv
from sqlalchemy import select

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.outbox_event import OutboxEvent
from certx.models.monitoring_task import MonitoringTask


QUEUE_NAME = "certx.monitoring.tasks"

MAX_PUBLISH_ATTEMPTS = 10
MAX_BACKOFF_SECONDS = 300
CANCELLED_EVENT_ERROR = (
    "Not published: associated monitoring task was cancelled "
    "before dispatch."
)


def create_rabbitmq_connection():

    username = os.getenv("RABBITMQ_DEFAULT_USER")
    password = os.getenv("RABBITMQ_DEFAULT_PASS")

    if not username or not password:
        raise RuntimeError(
            "RabbitMQ credentials are missing from .env"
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

    connection = pika.BlockingConnection(parameters)

    channel = connection.channel()

    channel.queue_declare(
        queue=QUEUE_NAME,
        durable=True
    )

    channel.confirm_delivery()

    return connection, channel


def fail_cancelled_task_events():

    failed_count = 0

    db = SessionLocal()

    try:

        events = db.execute(
            select(OutboxEvent)
            .join(
                MonitoringTask,
                OutboxEvent.monitoring_task_id
                == MonitoringTask.id
            )
            .where(
                OutboxEvent.status == "PENDING",
                MonitoringTask.status == "CANCELLED"
            )
            .order_by(OutboxEvent.id)
            .limit(100)
            .with_for_update(skip_locked=True)
        ).scalars().all()

        for event in events:

            event.status = "FAILED"

            event.last_error = CANCELLED_EVENT_ERROR

            failed_count += 1

        db.commit()

    except Exception:

        db.rollback()
        raise

    finally:

        db.close()

    if failed_count:

        print(
            f"MARKED {failed_count} CANCELLED-TASK "
            f"EVENT(S) AS FAILED."
        )

    return failed_count


def publish_pending_events():

    connection = None

    published_count = 0

    try:

        fail_cancelled_task_events()

        connection, channel = create_rabbitmq_connection()

        while True:

            db = SessionLocal()

            try:

                event = db.execute(
                    select(OutboxEvent)
                    .join(
                        MonitoringTask,
                        OutboxEvent.monitoring_task_id
                        == MonitoringTask.id
                    )
                    .where(
                        OutboxEvent.status == "PENDING",
                        OutboxEvent.available_at
                        <= datetime.now(timezone.utc),
                        OutboxEvent.attempts
                        < MAX_PUBLISH_ATTEMPTS,
                        MonitoringTask.status != "CANCELLED"
                    )
                    .order_by(OutboxEvent.id)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                ).scalars().first()

                if event is None:

                    db.rollback()
                    break

                try:

                    message = json.dumps(
                        event.payload
                    ).encode("utf-8")

                    properties = pika.BasicProperties(
                        content_type="application/json",
                        delivery_mode=2,
                        message_id=str(event.event_key),
                        type=event.event_type
                    )

                    channel.basic_publish(
                        exchange="",
                        routing_key=QUEUE_NAME,
                        body=message,
                        properties=properties,
                        mandatory=True
                    )

                    event.status = "PUBLISHED"

                    event.published_at = (
                        datetime.now(timezone.utc)
                    )

                    event.last_error = None

                    db.commit()

                    published_count += 1

                    print(
                        f"PUBLISHED EVENT {event.id} "
                        f"FOR TASK {event.monitoring_task_id}"
                    )

                except Exception as error:

                    event.attempts += 1

                    event.last_error = str(error)[:2000]

                    if (
                        event.attempts
                        >= MAX_PUBLISH_ATTEMPTS
                    ):

                        event.status = "FAILED"

                    else:

                        delay_seconds = min(
                            2 ** event.attempts,
                            MAX_BACKOFF_SECONDS
                        )

                        event.available_at = (
                            datetime.now(timezone.utc)
                            + timedelta(seconds=delay_seconds)
                        )

                    db.commit()

                    print(
                        f"EVENT {event.id} "
                        f"PUBLISH FAILED: {error}"
                    )

                    if isinstance(
                        error,
                        (
                            pika.exceptions.AMQPError,
                            OSError
                        )
                    ):

                        raise

            except Exception:

                db.rollback()
                raise

            finally:

                db.close()

    finally:

        if (
            connection is not None
            and connection.is_open
        ):

            connection.close()

    return published_count


if __name__ == "__main__":

    count = publish_pending_events()

    print(
        f"OUTBOX PUBLISHER FINISHED: "
        f"{count} event(s) published."
    )
