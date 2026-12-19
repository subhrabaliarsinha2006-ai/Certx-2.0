from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler

from certx.database.database import SessionLocal
from certx.metrics.prometheus_metrics import ACTIVE_DOMAINS
from certx.models.monitored_domain import MonitoredDomain
from certx.models.monitoring_task import MonitoringTask
from certx.services.task_queue_service import enqueue_monitoring_task


scheduler = BackgroundScheduler()

ACTIVE_TASK_STATUSES = (
    "PENDING",
    "RUNNING",
    "RETRY_WAIT",
)


def enqueue_due_domains(db, now=None):
    """
    Find active domains that are due for monitoring and enqueue
    tasks through the transactional task/outbox service.
    """

    if now is None:
        now = datetime.now(timezone.utc)

    domains = (
        db.query(MonitoredDomain)
        .filter(MonitoredDomain.is_active.is_(True))
        .order_by(MonitoredDomain.id.asc())
        .all()
    )

    ACTIVE_DOMAINS.set(len(domains))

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

    domain_ids = [
        domain.id
        for domain in due_domains
    ]

    active_domain_ids = set()

    if domain_ids:

        active_tasks = (
            db.query(MonitoringTask)
            .filter(
                MonitoringTask.monitored_domain_id.in_(domain_ids),
                MonitoringTask.status.in_(ACTIVE_TASK_STATUSES)
            )
            .all()
        )

        active_domain_ids = {
            task.monitored_domain_id
            for task in active_tasks
        }

    queued_tasks = 0
    skipped_active = 0
    enqueue_failures = 0
    results = []

    for domain in due_domains:

        if domain.id in active_domain_ids:

            skipped_active += 1

            results.append({
                "domain_id": domain.id,
                "hostname": domain.hostname,
                "status": "SKIPPED_ACTIVE_TASK"
            })

            continue

        try:

            result = enqueue_monitoring_task(
                db=db,
                hostname=domain.hostname,
                port=domain.port,
                monitored_domain_id=domain.id,
                connection_mode=domain.connection_mode,
                starttls_protocol=domain.starttls_protocol,
                ca_bundle_id=domain.ca_bundle_id
            )

            queued_tasks += 1

            results.append({
                "domain_id": domain.id,
                "hostname": domain.hostname,
                "status": "QUEUED",
                "task_id": result["task_id"],
                "event_id": result["event_id"]
            })

        except Exception as error:

            db.rollback()

            # A concurrent scheduler instance may have created
            # the active task after our initial lookup.
            existing_task = (
                db.query(MonitoringTask)
                .filter(
                    MonitoringTask.monitored_domain_id == domain.id,
                    MonitoringTask.status.in_(ACTIVE_TASK_STATUSES)
                )
                .first()
            )

            if existing_task is not None:

                skipped_active += 1

                results.append({
                    "domain_id": domain.id,
                    "hostname": domain.hostname,
                    "status": "SKIPPED_ACTIVE_TASK"
                })

                continue

            enqueue_failures += 1

            print(
                "CERTX TASK ENQUEUE ERROR:",
                domain.hostname,
                error
            )

            results.append({
                "domain_id": domain.id,
                "hostname": domain.hostname,
                "status": "ENQUEUE_FAILED",
                "error": str(error)
            })

    return {
        "total_registered_domains": len(domains),
        "domains_due_for_scan": len(due_domains),
        "queued_tasks": queued_tasks,
        "skipped_active_tasks": skipped_active,
        "enqueue_failures": enqueue_failures,
        "results": results
    }


def run_monitoring():

    db = SessionLocal()

    try:

        result = enqueue_due_domains(db)

        print("CERTX AUTOMATIC MONITORING QUEUE RESULT:")
        print(result)

        return result

    except Exception as error:

        db.rollback()

        print("CERTX MONITORING SCHEDULER ERROR:", error)

        return {
            "status": "FAILED",
            "error": str(error)
        }

    finally:

        db.close()


def start_scheduler():

    if scheduler.running:
        return

    scheduler.add_job(
        run_monitoring,
        trigger="interval",
        minutes=1,
        id="certx_monitoring",
        replace_existing=True,
        max_instances=1
    )

    scheduler.start()

    print("CERTX AUTOMATIC MONITORING SCHEDULER STARTED")


def stop_scheduler():

    if scheduler.running:
        scheduler.shutdown(wait=False)
        print("CERTX MONITORING SCHEDULER STOPPED")
