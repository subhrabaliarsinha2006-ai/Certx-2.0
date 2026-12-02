
from datetime import datetime, timezone

from sqlalchemy import Column, Integer, String, DateTime, ForeignKey

from certx.database.database import Base


class Alert(Base):

    __tablename__ = "alerts"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    hostname = Column(
        String(253),
        nullable=False,
        index=True
    )

    port = Column(
        Integer,
        nullable=False,
        default=443
    )

    severity = Column(
        String(20),
        nullable=False
    )

    issue = Column(
        String(255),
        nullable=False
    )

    recommendation = Column(
        String(500),
        nullable=False
    )

    status = Column(
        String(20),
        nullable=False,
        default="ACTIVE",
        index=True
    )

    scan_id = Column(
        Integer,
        ForeignKey("scan_history.id"),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    acknowledged_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    resolved_at = Column(
        DateTime(timezone=True),
        nullable=True
    )
