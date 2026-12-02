
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from certx.database.database import get_db
from certx.models.monitored_domain import MonitoredDomain
from certx.models.scan_history import ScanHistory
from certx.scanner.tls_scanner import validate_hostname
from certx.services.monitoring_service import monitor_domain


router = APIRouter(
    prefix="/monitoring",
    tags=["Automatic Monitoring"]
)


class DomainRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    interval_minutes: int = Field(default=60, ge=1, le=10080)


@router.post("/domains")
def register_domain(
    request: DomainRequest,
    db: Session = Depends(get_db)
):

    try:
        hostname = validate_hostname(request.hostname)

        domain = MonitoredDomain(
            hostname=hostname,
            port=request.port,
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
            "interval_minutes": domain.interval_minutes,
            "is_active": domain.is_active
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="This domain and port are already registered."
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
