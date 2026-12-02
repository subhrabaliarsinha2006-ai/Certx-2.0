
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    UniqueConstraint
)

from certx.database.database import Base


class MonitoredDomain(Base):

    __tablename__ = "monitored_domains"

    __table_args__ = (
        UniqueConstraint(
            "hostname",
            "port",
            name="unique_monitored_domain"
        ),
    )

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

    interval_minutes = Column(
        Integer,
        nullable=False,
        default=60
    )

    is_active = Column(
        Boolean,
        default=True,
        nullable=False
    )

    last_scanned_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
