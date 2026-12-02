
import asyncio
import ssl

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from certx.scanner.tls_scanner import scan_certificate
from certx.security.risk_assessor import assess_certificate
from certx.database.database import get_db
from certx.models.scan_history import ScanHistory


router = APIRouter(
    prefix="/scan",
    tags=["Certificate Scanner"]
)


class ScanRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)


# 1. Certificate Scanning and Risk Assessment

@router.post("/")
async def scan_endpoint(
    request: ScanRequest,
    db: Session = Depends(get_db)
):

    hostname = request.hostname.strip().lower()

    if (
        "://" in hostname
        or "/" in hostname
        or " " in hostname
        or hostname.startswith(".")
    ):
        raise HTTPException(
            status_code=400,
            detail="Enter a valid hostname without https:// or a path."
        )

    try:
        result = await asyncio.to_thread(
            scan_certificate,
            hostname,
            request.port
        )

        assessment = assess_certificate(result)

        result["security_assessment"] = assessment

        history = ScanHistory(
            hostname=hostname,
            port=request.port,
            security_score=assessment["security_score"],
            risk_level=assessment["risk_level"],
            scan_status=result["scan_status"],
            scan_result=result
        )

        db.add(history)
        db.commit()
        db.refresh(history)

        result["scan_id"] = history.id

        return result

    except ssl.SSLError as error:
        raise HTTPException(
            status_code=400,
            detail=f"TLS verification failed: {error}"
        )

    except (OSError, ValueError, TimeoutError) as error:
        raise HTTPException(
            status_code=502,
            detail=f"Certificate scan failed: {error}"
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Database error: scan result could not be saved."
        )


# 2. Retrieve Scan History

@router.get("/history")
async def get_scan_history(
    db: Session = Depends(get_db)
):

    try:
        records = (
            db.query(ScanHistory)
            .order_by(ScanHistory.id.desc())
            .limit(50)
            .all()
        )

        history = []

        for record in records:
            history.append({
                "scan_id": record.id,
                "hostname": record.hostname,
                "port": record.port,
                "security_score": record.security_score,
                "risk_level": record.risk_level,
                "scan_status": record.scan_status,
                "scanned_at": record.scanned_at.isoformat()
            })

        return {
            "total_scans": len(history),
            "history": history
        }

    except SQLAlchemyError:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve scan history."
        )


# 3. Retrieve an Individual Scan

@router.get("/history/{scan_id}")
async def get_scan_by_id(
    scan_id: int,
    db: Session = Depends(get_db)
):

    try:
        record = (
            db.query(ScanHistory)
            .filter(ScanHistory.id == scan_id)
            .first()
        )

        if record is None:
            raise HTTPException(
                status_code=404,
                detail="Scan record not found."
            )

        return {
            "scan_id": record.id,
            "hostname": record.hostname,
            "port": record.port,
            "security_score": record.security_score,
            "risk_level": record.risk_level,
            "scan_status": record.scan_status,
            "scanned_at": record.scanned_at.isoformat(),
            "scan_result": record.scan_result
        }

    except HTTPException:
        raise

    except SQLAlchemyError:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve scan record."
        )


# 4. Certificate Expiry Monitoring

@router.get("/expiring")
async def get_expiring_certificates(
    days: int = 30,
    db: Session = Depends(get_db)
):

    if days < 1 or days > 365:
        raise HTTPException(
            status_code=400,
            detail="Days must be between 1 and 365."
        )

    try:
        records = (
            db.query(ScanHistory)
            .order_by(ScanHistory.id.desc())
            .all()
        )

        latest_scans = {}

        for record in records:
            key = (record.hostname, record.port)

            if key not in latest_scans:
                latest_scans[key] = record

        expiring = []

        for record in latest_scans.values():

            certificate = (
                record.scan_result.get("certificate", {})
            )

            days_remaining = certificate.get("days_remaining")

            if days_remaining is None or days_remaining > days:
                continue

            if days_remaining < 0:
                status = "EXPIRED"
            elif days_remaining <= 15:
                status = "CRITICAL"
            else:
                status = "WARNING"

            expiring.append({
                "scan_id": record.id,
                "hostname": record.hostname,
                "port": record.port,
                "days_remaining": days_remaining,
                "expiry_status": status,
                "expires_at": certificate.get("expires_at")
            })

        expiring.sort(
            key=lambda item: item["days_remaining"]
        )

        return {
            "monitoring_window_days": days,
            "total_expiring_certificates": len(expiring),
            "certificates": expiring
        }

    except SQLAlchemyError:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve certificate expiry information."
        )
