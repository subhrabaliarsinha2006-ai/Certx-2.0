
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from certx.database.database import get_db
from certx.models.alert import Alert


router = APIRouter(
    prefix="/alerts",
    tags=["Alert Management"]
)


@router.get("/")
def list_alerts(
    status: str = Query(default=None),
    severity: str = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):

    query = db.query(Alert)

    if status is not None:

        if status not in ("ACTIVE", "ACKNOWLEDGED", "RESOLVED"):
            raise HTTPException(
                status_code=400,
                detail="Invalid alert status."
            )

        query = query.filter(Alert.status == status)

    if severity is not None:

        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            raise HTTPException(
                status_code=400,
                detail="Invalid alert severity."
            )

        query = query.filter(Alert.severity == severity)

    alerts = (
        query
        .order_by(Alert.id.desc())
        .limit(limit)
        .all()
    )

    return {
        "total_alerts_returned": len(alerts),
        "alerts": [
            {
                "alert_id": alert.id,
                "hostname": alert.hostname,
                "port": alert.port,
                "connection_mode": alert.connection_mode,
                "starttls_protocol": alert.starttls_protocol,
                "ca_bundle_id": alert.ca_bundle_id,
                "severity": alert.severity,
                "issue": alert.issue,
                "recommendation": alert.recommendation,
                "status": alert.status,
                "scan_id": alert.scan_id,
                "created_at": (
                    alert.created_at.isoformat()
                    if alert.created_at else None
                ),
                "acknowledged_at": (
                    alert.acknowledged_at.isoformat()
                    if alert.acknowledged_at else None
                ),
                "resolved_at": (
                    alert.resolved_at.isoformat()
                    if alert.resolved_at else None
                )
            }
            for alert in alerts
        ]
    }


@router.patch("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found."
        )

    if alert.status == "RESOLVED":
        raise HTTPException(
            status_code=400,
            detail="Resolved alerts cannot be acknowledged."
        )

    if alert.status == "ACKNOWLEDGED":
        return {
            "message": "Alert is already acknowledged.",
            "alert_id": alert.id,
            "hostname": alert.hostname,
            "port": alert.port,
            "connection_mode": alert.connection_mode,
            "starttls_protocol": alert.starttls_protocol,
            "ca_bundle_id": alert.ca_bundle_id,
            "status": alert.status
        }

    alert.status = "ACKNOWLEDGED"
    alert.acknowledged_at = datetime.now(timezone.utc)

    try:
        db.commit()
        db.refresh(alert)

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to acknowledge alert."
        )

    return {
        "message": "Alert acknowledged successfully.",
        "alert_id": alert.id,
        "hostname": alert.hostname,
        "port": alert.port,
        "connection_mode": alert.connection_mode,
        "starttls_protocol": alert.starttls_protocol,
        "ca_bundle_id": alert.ca_bundle_id,
        "status": alert.status,
        "acknowledged_at": (
            alert.acknowledged_at.isoformat()
            if alert.acknowledged_at else None
        )
    }


@router.patch("/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found."
        )

    if alert.status == "RESOLVED":
        return {
            "message": "Alert is already resolved.",
            "alert_id": alert.id,
            "hostname": alert.hostname,
            "port": alert.port,
            "connection_mode": alert.connection_mode,
            "starttls_protocol": alert.starttls_protocol,
            "ca_bundle_id": alert.ca_bundle_id,
            "status": alert.status
        }

    alert.status = "RESOLVED"
    alert.resolved_at = datetime.now(timezone.utc)

    try:
        db.commit()
        db.refresh(alert)

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to resolve alert."
        )

    return {
        "message": "Alert resolved successfully.",
        "alert_id": alert.id,
        "hostname": alert.hostname,
        "port": alert.port,
        "connection_mode": alert.connection_mode,
        "starttls_protocol": alert.starttls_protocol,
        "ca_bundle_id": alert.ca_bundle_id,
        "status": alert.status,
        "resolved_at": (
            alert.resolved_at.isoformat()
            if alert.resolved_at else None
        )
    }
