
import uuid
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent


def enqueue_monitoring_task(
    db,
    hostname,
    port=443,
    monitored_domain_id=None,
    max_attempts=5
):
    """
    Create a monitoring task and its outbox event
    in one database transaction.
    """

    hostname = hostname.strip().lower()

    if not hostname:
        raise ValueError("Hostname cannot be empty.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1.")

    now = datetime.now(timezone.utc)

    try:
        task = MonitoringTask(
            monitored_domain_id=monitored_domain_id,
            hostname=hostname,
            port=port,
            status="PENDING",
            attempts=0,
            max_attempts=max_attempts,
            available_at=now,
            created_at=now,
            updated_at=now
        )

        db.add(task)
        db.flush()

        event = OutboxEvent(
            event_key=f"monitoring-task-{task.id}-{uuid.uuid4().hex}",
            event_type="MONITORING_TASK_REQUESTED",
            monitoring_task_id=task.id,
            payload={
                "task_id": task.id,
                "hostname": hostname,
                "port": port
            },
            status="PENDING",
            attempts=0,
            available_at=now,
            created_at=now
        )

        db.add(event)

        db.commit()

        db.refresh(task)
        db.refresh(event)

        return {
            "task_id": task.id,
            "event_id": event.id,
            "hostname": task.hostname,
            "port": task.port,
            "status": task.status,
            "event_status": event.status
        }

    except Exception:
        db.rollback()
        raise
