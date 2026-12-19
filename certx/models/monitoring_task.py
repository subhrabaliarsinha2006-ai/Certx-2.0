
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
    CheckConstraint,
    Index,
    text,
)

from certx.database.database import Base


class MonitoringTask(Base):

    __tablename__ = "monitoring_tasks"

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'RETRY_WAIT', 'SUCCEEDED', 'FAILED', 'CANCELLED')",
            name="check_monitoring_task_status",
        ),
        CheckConstraint(
            "attempts >= 0",
            name="check_monitoring_task_attempts",
        ),
        CheckConstraint(
            "max_attempts > 0",
            name="check_monitoring_task_max_attempts",
        ),
        Index(
            "uq_active_monitoring_task_domain",
            "monitored_domain_id",
            unique=True,
            postgresql_where=text(
                "status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"
            ),
            sqlite_where=text(
                "status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"
            ),
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
        index=True,
    )

    monitored_domain_id = Column(
        Integer,
        ForeignKey("monitored_domains.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    hostname = Column(
        String(253),
        nullable=False,
    )

    port = Column(
        Integer,
        nullable=False,
        default=443,
    )

    connection_mode = Column(
        String(20),
        nullable=False,
        default="TLS",
        server_default="TLS",
    )

    starttls_protocol = Column(
        String(20),
        nullable=False,
        default="NONE",
        server_default="NONE",
    )

    ca_bundle_id = Column(
        String(100),
        nullable=True,
    )

    status = Column(
        String(20),
        nullable=False,
        default="PENDING",
        index=True,
    )

    attempts = Column(
        Integer,
        nullable=False,
        default=0,
    )

    max_attempts = Column(
        Integer,
        nullable=False,
        default=5,
    )

    available_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    locked_by = Column(
        String(100),
        nullable=True,
    )

    locked_until = Column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    started_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    completed_at = Column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_error = Column(
        Text,
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
