
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
    JSON,
    CheckConstraint,
    Index
)

from certx.database.database import Base


class OutboxEvent(Base):

    __tablename__ = "outbox_events"

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'PUBLISHED', 'FAILED')",
            name="check_outbox_event_status"
        ),
        CheckConstraint(
            "attempts >= 0",
            name="check_outbox_event_attempts"
        ),
        Index(
            "ix_outbox_pending_events",
            "status",
            "available_at"
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    event_key = Column(
        String(100),
        nullable=False,
        unique=True,
        index=True
    )

    event_type = Column(
        String(100),
        nullable=False
    )

    monitoring_task_id = Column(
        Integer,
        ForeignKey("monitoring_tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    payload = Column(
        JSON,
        nullable=False
    )

    status = Column(
        String(20),
        nullable=False,
        default="PENDING",
        index=True
    )

    attempts = Column(
        Integer,
        nullable=False,
        default=0
    )

    available_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    published_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    last_error = Column(
        Text,
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
