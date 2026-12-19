
from datetime import datetime, timezone

from sqlalchemy import Column, Integer, String, DateTime, JSON

from certx.database.database import Base


class ScanHistory(Base):

    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)

    hostname = Column(String(253), nullable=False, index=True)

    port = Column(Integer, nullable=False, default=443)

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

    security_score = Column(Integer, nullable=True)

    risk_level = Column(String(20), nullable=True)

    scan_status = Column(String(30), nullable=False)

    scan_result = Column(JSON, nullable=False)

    scanned_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
