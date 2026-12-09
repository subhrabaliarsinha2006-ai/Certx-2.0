
from datetime import datetime, timezone, timedelta
from time import perf_counter

from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from certx.models.monitored_domain import MonitoredDomain
from certx.models.scan_history import ScanHistory
from certx.models.alert import Alert

from certx.scanner.tls_scanner import scan_certificate
from certx.security.risk_assessor import assess_certificate
from certx.security.anomaly_detector import detect_tls_anomalies

from certx.metrics.prometheus_metrics import (
    TOTAL_SCANS,
    SUCCESSFUL_SCANS,
    FAILED_SCANS,
    ACTIVE_DOMAINS,
    TOTAL_ALERTS,
    SCAN_DURATION
)


HISTORICAL_SCAN_LIMIT = 10


def generate_alerts(db: Session, hostname, port, scan_id, findings):

    created_alerts = 0

    for finding in findings:

        issue = finding.get("issue")

        if not issue:
            continue

        existing_alert = (
            db.query(Alert)
            .filter(
                Alert.hostname == hostname,
                Alert.port == port,
                Alert.issue == issue,
                Alert.status.in_(["ACTIVE", "ACKNOWLEDGED"])
            )
            .first()
        )

        if existing_alert:

            existing_alert.severity = finding["severity"]
            existing_alert.recommendation = finding["recommendation"]
            existing_alert.scan_id = scan_id

            continue

        alert = Alert(
            hostname=hostname,
            port=port,
            severity=finding["severity"],
            issue=issue,
            recommendation=finding["recommendation"],
            status="ACTIVE",
            scan_id=scan_id
        )

        db.add(alert)
        created_alerts += 1

        TOTAL_ALERTS.labels(
            severity=finding["severity"]
        ).inc()

    return created_alerts


def get_previous_successful_scans(
    db: Session,
    hostname: str,
    port: int
):
    """
    Retrieve recent successful scans for historical comparison.

    Results are ordered newest first, as required by the
    TLS anomaly detector.
    """

    previous_histories = (
        db.query(ScanHistory)
        .filter(
            ScanHistory.hostname == hostname,
            ScanHistory.port == port,
            ScanHistory.scan_status == "SUCCESS"
        )
        .order_by(
            ScanHistory.scanned_at.desc(),
            ScanHistory.id.desc()
        )
        .limit(HISTORICAL_SCAN_LIMIT)
        .all()
    )

    previous_scans = [
        history.scan_result
        for history in previous_histories
        if isinstance(history.scan_result, dict)
    ]

    return previous_scans


def monitor_domain(db: Session, domain: MonitoredDomain):

    hostname = domain.hostname
    port = domain.port

    TOTAL_SCANS.inc()

    start_time = perf_counter()

    try:

        # Step 1: Scan the endpoint.
        result = scan_certificate(hostname, port)

        # Step 2: Retrieve historical successful scans
        # before saving the current scan.
        previous_scans = get_previous_successful_scans(
            db,
            hostname,
            port
        )

        # Step 3: Perform static security assessment.
        assessment = assess_certificate(result)

        # Step 4: Detect historical TLS anomalies.
        anomaly_findings = detect_tls_anomalies(
            result,
            previous_scans
        )

        # Step 5: Preserve both assessment types.
        result["anomaly_findings"] = anomaly_findings
        result["security_assessment"] = assessment

        combined_findings = (
            assessment.get("findings", []) or []
        ) + anomaly_findings

        # Step 6: Save scan history.
        history = ScanHistory(
            hostname=hostname,
            port=port,
            security_score=assessment["security_score"],
            risk_level=assessment["risk_level"],
            scan_status=result["scan_status"],
            scan_result=result
        )

        db.add(history)
        db.flush()

        # Step 7: Generate alerts from both static
        # security findings and historical anomalies.
        alerts_created = generate_alerts(
            db,
            hostname,
            port,
            history.id,
            combined_findings
        )

        domain.last_scanned_at = datetime.now(timezone.utc)

        db.commit()
        db.refresh(history)

        SUCCESSFUL_SCANS.inc()

        return {
            "hostname": hostname,
            "port": port,
            "status": "SUCCESS",
            "security_score": assessment["security_score"],
            "risk_level": assessment["risk_level"],
            "scan_id": history.id,
            "alerts_created": alerts_created,
            "anomalies_detected": len(anomaly_findings)
        }

    except Exception as error:

        db.rollback()

        FAILED_SCANS.inc()

        try:
            domain.last_scanned_at = datetime.now(timezone.utc)
            db.commit()
        except SQLAlchemyError:
            db.rollback()

        return {
            "hostname": hostname,
            "port": port,
            "status": "FAILED",
            "error": str(error)
        }

    finally:

        SCAN_DURATION.observe(
            perf_counter() - start_time
        )


def monitor_all_domains(db: Session):

    domains = (
        db.query(MonitoredDomain)
        .filter(MonitoredDomain.is_active.is_(True))
        .all()
    )

    ACTIVE_DOMAINS.set(len(domains))

    now = datetime.now(timezone.utc)

    due_domains = []

    for domain in domains:

        if domain.last_scanned_at is None:
            due_domains.append(domain)
            continue

        last_scanned = domain.last_scanned_at

        if last_scanned.tzinfo is None:
            last_scanned = last_scanned.replace(
                tzinfo=timezone.utc
            )

        next_scan_time = last_scanned + timedelta(
            minutes=domain.interval_minutes
        )

        if now >= next_scan_time:
            due_domains.append(domain)

    results = []

    for domain in due_domains:
        result = monitor_domain(db, domain)
        results.append(result)

    return {
        "total_registered_domains": len(domains),
        "domains_due_for_scan": len(due_domains),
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
