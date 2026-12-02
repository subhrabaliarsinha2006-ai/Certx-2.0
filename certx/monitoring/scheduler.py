
from apscheduler.schedulers.background import BackgroundScheduler

from certx.database.database import SessionLocal
from certx.services.monitoring_service import monitor_all_domains


scheduler = BackgroundScheduler()


def run_monitoring():

    db = SessionLocal()

    try:
        result = monitor_all_domains(db)
        print("CERTX AUTOMATIC MONITORING RESULT:")
        print(result)

    except Exception as error:
        print("CERTX MONITORING ERROR:", error)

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
