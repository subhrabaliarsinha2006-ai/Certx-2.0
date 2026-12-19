import uuid
from datetime import datetime, timezone

from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent


def enqueue_monitoring_task(
    db,
    hostname,
    port=443,
    monitored_domain_id=None,
    max_attempts=5,
    connection_mode="TLS",
    starttls_protocol="NONE",
    ca_bundle_id=None
):
    """
    Create a monitoring task and its outbox event
    in one database transaction.
    """

    if not isinstance(hostname, str):
        raise ValueError("Hostname must be a string.")

    hostname = hostname.strip().lower()

    if not hostname:
        raise ValueError("Hostname cannot be empty.")

    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
        raise ValueError("max_attempts must be at least 1.")

    if not isinstance(connection_mode, str):
        raise ValueError("Connection mode must be a string.")

    if not isinstance(starttls_protocol, str):
        raise ValueError("STARTTLS protocol must be a string.")

    connection_mode = connection_mode.strip().upper()
    starttls_protocol = starttls_protocol.strip().upper()

    valid_configurations = {
        ("TLS", "NONE"),
        ("STARTTLS", "SMTP")
    }

    if (connection_mode, starttls_protocol) not in valid_configurations:
        raise ValueError(
            "Invalid connection configuration. "
            "Use TLS/NONE or STARTTLS/SMTP."
        )

    if ca_bundle_id is not None:
        if not isinstance(ca_bundle_id, str):
            raise ValueError("CA bundle ID must be a string.")

        ca_bundle_id = ca_bundle_id.strip().upper()

        if not ca_bundle_id:
            raise ValueError("CA bundle ID cannot be empty.")

    now = datetime.now(timezone.utc)

    try:
        task = MonitoringTask(
            monitored_domain_id=monitored_domain_id,
            hostname=hostname,
            port=port,
            connection_mode=connection_mode,
            starttls_protocol=starttls_protocol,
            ca_bundle_id=ca_bundle_id,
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
                "port": port,
                "connection_mode": connection_mode,
                "starttls_protocol": starttls_protocol,
                "ca_bundle_id": ca_bundle_id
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
            "connection_mode": task.connection_mode,
            "starttls_protocol": task.starttls_protocol,
            "ca_bundle_id": task.ca_bundle_id,
            "status": task.status,
            "event_status": event.status
        }

    except Exception:
        db.rollback()
        raise
