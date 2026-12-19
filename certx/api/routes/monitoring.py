from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from certx.database.database import get_db
from certx.models.monitored_domain import MonitoredDomain
from certx.models.scan_history import ScanHistory
from certx.scanner.tls_scanner import validate_hostname
from certx.scanner.ca_registry import get_ca_bundle_path
from certx.services.monitoring_service import monitor_domain


router = APIRouter(
    prefix="/monitoring",
    tags=["Automatic Monitoring"]
)


class DomainRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    interval_minutes: int = Field(default=60, ge=1, le=10080)
    connection_mode: str = Field(default="TLS", min_length=3, max_length=8)
    starttls_protocol: str = Field(default="NONE", min_length=4, max_length=10)
    ca_bundle_id: str | None = Field(default=None, max_length=50)


def validate_tls_configuration(connection_mode, starttls_protocol, ca_bundle_id):
    connection_mode = connection_mode.strip().upper()
    starttls_protocol = starttls_protocol.strip().upper()

    if connection_mode not in {"TLS", "STARTTLS"}:
        raise ValueError("Connection mode must be TLS or STARTTLS.")

    if connection_mode == "TLS" and starttls_protocol != "NONE":
        raise ValueError("TLS connections must use starttls_protocol NONE.")

    if connection_mode == "STARTTLS" and starttls_protocol != "SMTP":
        raise ValueError("Only SMTP STARTTLS is currently supported.")

    if ca_bundle_id is not None:
        ca_bundle_id = ca_bundle_id.strip().upper()
        if not ca_bundle_id:
            ca_bundle_id = None
        else:
            get_ca_bundle_path(ca_bundle_id)

    return connection_mode, starttls_protocol, ca_bundle_id


@router.post("/domains")
def register_domain(
    request: DomainRequest,
    db: Session = Depends(get_db)
):
    try:
        hostname = validate_hostname(request.hostname)

        connection_mode, starttls_protocol, ca_bundle_id = (
            validate_tls_configuration(
                request.connection_mode,
                request.starttls_protocol,
                request.ca_bundle_id
            )
        )

        domain = MonitoredDomain(
            hostname=hostname,
            port=request.port,
            connection_mode=connection_mode,
            starttls_protocol=starttls_protocol,
            ca_bundle_id=ca_bundle_id,
            interval_minutes=request.interval_minutes,
            is_active=True
        )

        db.add(domain)
        db.commit()
        db.refresh(domain)

        return {
            "message": "Domain registered successfully.",
            "domain_id": domain.id,
            "hostname": domain.hostname,
            "port": domain.port,
            "connection_mode": domain.connection_mode,
            "starttls_protocol": domain.starttls_protocol,
            "ca_bundle_id": domain.ca_bundle_id,
            "interval_minutes": domain.interval_minutes,
            "is_active": domain.is_active
        }

    except ValueError as error:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(error))

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="This domain, port, and TLS configuration are already registered."
        )

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to register domain."
        )


@router.get("/domains")
def list_domains(
    db: Session = Depends(get_db)
):
    domains = (
        db.query(MonitoredDomain)
        .order_by(MonitoredDomain.id.desc())
        .all()
    )

    return {
        "total_domains": len(domains),
        "domains": [
            {
                "domain_id": domain.id,
                "hostname": domain.hostname,
                "port": domain.port,
                "connection_mode": domain.connection_mode,
                "starttls_protocol": domain.starttls_protocol,
                "ca_bundle_id": domain.ca_bundle_id,
                "interval_minutes": domain.interval_minutes,
                "is_active": domain.is_active,
                "last_scanned_at": (
                    domain.last_scanned_at.isoformat()
                    if domain.last_scanned_at else None
                )
            }
            for domain in domains
        ]
    }


@router.delete("/domains/{domain_id}")
def deactivate_domain(
    domain_id: int,
    db: Session = Depends(get_db)
):
    domain = (
        db.query(MonitoredDomain)
        .filter(MonitoredDomain.id == domain_id)
        .first()
    )

    if domain is None:
        raise HTTPException(
            status_code=404,
            detail="Monitored domain not found."
        )

    domain.is_active = False

    try:
        db.commit()

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to deactivate domain."
        )

    return {
        "message": "Domain monitoring deactivated.",
        "domain_id": domain.id,
        "hostname": domain.hostname,
        "is_active": domain.is_active
    }


@router.post("/run")
def run_monitoring_now(
    db: Session = Depends(get_db)
):
    domains = (
        db.query(MonitoredDomain)
        .filter(MonitoredDomain.is_active.is_(True))
        .order_by(MonitoredDomain.id.asc())
        .all()
    )

    results = []

    for domain in domains:
        result = monitor_domain(db, domain)
        results.append(result)

    return {
        "message": "Manual monitoring completed.",
        "total_active_domains": len(domains),
        "successful_scans": sum(
            1 for result in results
            if result["status"] == "SUCCESS"
        ),
        "failed_scans": sum(
            1 for result in results
            if result["status"] == "FAILED"
        ),
        "results": results
    }


@router.get("/history")
def monitoring_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    records = (
        db.query(ScanHistory)
        .order_by(ScanHistory.id.desc())
        .limit(limit)
        .all()
    )

    return {
        "total_records_returned": len(records),
        "history": [
            {
                "scan_id": record.id,
                "hostname": record.hostname,
                "port": record.port,
                "connection_mode": record.connection_mode,
                "starttls_protocol": record.starttls_protocol,
                "ca_bundle_id": record.ca_bundle_id,
                "security_score": record.security_score,
                "risk_level": record.risk_level,
                "scan_status": record.scan_status,
                "scanned_at": (
                    record.scanned_at.isoformat()
                    if record.scanned_at else None
                ),
                "scan_result": record.scan_result
            }
            for record in records
        ]
    }
