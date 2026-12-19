import json
import os
import sys
import time
import uuid
import threading

from datetime import datetime, timezone, timedelta
from functools import partial
from pathlib import Path
from time import perf_counter

import pika
from prometheus_client import start_http_server
from dotenv import load_dotenv
from sqlalchemy import select, or_
from sqlalchemy.exc import SQLAlchemyError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from certx.database.database import SessionLocal
from certx.models.monitoring_task import MonitoringTask
from certx.models.outbox_event import OutboxEvent
from certx.models.scan_history import ScanHistory
from certx.models.monitored_domain import MonitoredDomain

from certx.scanner.tls_scanner import scan_certificate
from certx.security.risk_assessor import assess_certificate
from certx.security.anomaly_detector import detect_tls_anomalies
from certx.services.monitoring_service import generate_alerts

from certx.metrics.prometheus_metrics import (
    TOTAL_SCANS,
    SUCCESSFUL_SCANS,
    FAILED_SCANS,
    SCAN_DURATION,
    TASKS_CLAIMED,
    TASKS_COMPLETED,
    TASKS_PERMANENTLY_FAILED,
    TASKS_RETRIED,
    TASKS_IN_PROGRESS,
    TASK_EXECUTION_DURATION,
)


QUEUE_NAME = "certx.monitoring.tasks"

WORKER_ID = f"certx-worker-{uuid.uuid4().hex[:12]}"

TASK_LEASE_SECONDS = int(
    os.getenv("CERTX_TASK_LEASE_SECONDS", "120")
)

if TASK_LEASE_SECONDS < 3:
    raise ValueError("CERTX_TASK_LEASE_SECONDS must be at least 3.")

HEARTBEAT_INTERVAL_SECONDS = max(
    1,
    TASK_LEASE_SECONDS / 3,
)

MAX_RECOVERY_BATCH = 20
MAX_BACKOFF_SECONDS = 300


def utc_now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------
# RABBITMQ CONNECTION
# ---------------------------------------------------------

def create_rabbitmq_connection():

    username = os.getenv("RABBITMQ_DEFAULT_USER")
    password = os.getenv("RABBITMQ_DEFAULT_PASS")

    if not username or not password:
        raise RuntimeError(
            "RabbitMQ credentials are missing from .env"
        )

    credentials = pika.PlainCredentials(
        username,
        password,
    )

    parameters = pika.ConnectionParameters(
        host="127.0.0.1",
        port=5672,
        credentials=credentials,
        heartbeat=60,
        blocked_connection_timeout=30,
        connection_attempts=3,
        retry_delay=2,
    )

    connection = pika.BlockingConnection(parameters)

    channel = connection.channel()

    channel.queue_declare(
        queue=QUEUE_NAME,
        durable=True,
    )

    channel.basic_qos(
        prefetch_count=1
    )

    return connection, channel


# ---------------------------------------------------------
# THREAD-SAFE RABBITMQ ACKNOWLEDGEMENT
# ---------------------------------------------------------

def acknowledge_message(channel, delivery_tag):

    if channel.is_open:
        channel.basic_ack(
            delivery_tag=delivery_tag
        )


def reject_message(channel, delivery_tag):

    if channel.is_open:
        channel.basic_nack(
            delivery_tag=delivery_tag,
            requeue=True,
        )


def schedule_acknowledgement(
    connection,
    channel,
    delivery_tag,
):

    try:
        # Pika documents add_callback_threadsafe() as the
        # thread-safe way to request work on the connection thread.
        # Do not inspect connection.is_open from this background thread.
        connection.add_callback_threadsafe(
            partial(
                acknowledge_message,
                channel,
                delivery_tag,
            )
        )

    except pika.exceptions.ConnectionWrongStateError:
        print(
            "COULD NOT SCHEDULE ACKNOWLEDGEMENT: "
            "RABBITMQ CONNECTION IS CLOSED.",
            flush=True,
        )


def schedule_rejection(
    connection,
    channel,
    delivery_tag,
):

    try:
        connection.add_callback_threadsafe(
            partial(
                reject_message,
                channel,
                delivery_tag,
            )
        )

    except pika.exceptions.ConnectionWrongStateError:
        print(
            "COULD NOT SCHEDULE REJECTION: "
            "RABBITMQ CONNECTION IS CLOSED.",
            flush=True,
        )


# ---------------------------------------------------------
# RETRY MANAGEMENT
# ---------------------------------------------------------

def calculate_retry_time(attempts):

    delay_seconds = min(
        2 ** attempts,
        MAX_BACKOFF_SECONDS,
    )

    return utc_now() + timedelta(
        seconds=delay_seconds
    )


def create_retry_event(db, task, retry_time):

    event_key = (
        f"monitoring-task-{task.id}-retry-{task.attempts}"
    )

    existing_event = db.execute(
        select(OutboxEvent.id).where(
            OutboxEvent.event_key == event_key
        )
    ).scalar_one_or_none()

    if existing_event is not None:
        return

    event = OutboxEvent(
        event_key=event_key,
        event_type="MONITORING_TASK_RETRY",
        monitoring_task_id=task.id,
        payload={
            "task_id": task.id,
            "hostname": task.hostname,
            "port": task.port,
            "connection_mode": task.connection_mode,
            "starttls_protocol": task.starttls_protocol,
            "ca_bundle_id": task.ca_bundle_id,
        },
        status="PENDING",
        attempts=0,
        available_at=retry_time,
        created_at=utc_now(),
    )

    db.add(event)

# ---------------------------------------------------------
# TASK CLAIMING
# ---------------------------------------------------------

def claim_task(task_id):

    db = SessionLocal()
    permanently_failed = False

    try:

        with db.begin():

            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
                .with_for_update()
            ).scalar_one_or_none()

            if task is None:
                return "MISSING", None

            if task.status in (
                "SUCCEEDED",
                "FAILED",
                "CANCELLED",
            ):
                return "TERMINAL", None

            now = utc_now()

            if (
                task.status == "RUNNING"
                and task.locked_until is not None
                and task.locked_until > now
            ):
                return "ALREADY_RUNNING", None

            if (
                task.status in ("PENDING", "RETRY_WAIT")
                and task.available_at > now
            ):
                return "NOT_DUE", None

            if task.attempts >= task.max_attempts:

                task.status = "FAILED"
                task.completed_at = now
                task.locked_by = None
                task.locked_until = None

                task.last_error = (
                    "Maximum execution attempts reached."
                )

                task.updated_at = now
                permanently_failed = True

            else:
                task.status = "RUNNING"
                task.attempts += 1
                task.locked_by = WORKER_ID

                task.locked_until = now + timedelta(
                    seconds=TASK_LEASE_SECONDS
                )

                if task.started_at is None:
                    task.started_at = now

                task.updated_at = now

                task_data = {
                    "id": task.id,
                    "hostname": task.hostname,
                    "port": task.port,
                    "connection_mode": task.connection_mode,
                    "starttls_protocol": task.starttls_protocol,
                    "ca_bundle_id": task.ca_bundle_id,
                    "monitored_domain_id": task.monitored_domain_id,
                    "attempts": task.attempts,
                }

        if permanently_failed:
            TASKS_PERMANENTLY_FAILED.inc()
            return "TERMINAL", None

        return "CLAIMED", task_data

    finally:
        db.close()


# ---------------------------------------------------------
# DATABASE TASK LEASE HEARTBEAT
# ---------------------------------------------------------

def renew_task_lease(task_id, worker_id):

    db = SessionLocal()

    try:

        with db.begin():

            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
                .with_for_update()
            ).scalar_one_or_none()

            now = utc_now()

            if (
                task is None
                or task.status != "RUNNING"
                or task.locked_by != worker_id
                or task.locked_until is None
                or task.locked_until <= now
            ):
                return False

            task.locked_until = now + timedelta(
                seconds=TASK_LEASE_SECONDS
            )

            task.updated_at = now

        return True

    finally:
        db.close()


def heartbeat_loop(
    task_id,
    worker_id,
    stop_event,
    lease_lost_event,
):

    while not stop_event.wait(
        HEARTBEAT_INTERVAL_SECONDS
    ):

        try:

            renewed = renew_task_lease(
                task_id,
                worker_id,
            )

            if not renewed:

                lease_lost_event.set()

                print(
                    f"TASK {task_id}: "
                    "HEARTBEAT STOPPED - LEASE LOST",
                    flush=True,
                )

                return

            print(
                f"TASK {task_id}: "
                f"LEASE RENEWED BY {worker_id}",
                flush=True,
            )

        except Exception as error:

            lease_lost_event.set()

            print(
                f"TASK {task_id}: "
                f"HEARTBEAT ERROR - LEASE MARKED LOST: {error}",
                flush=True,
            )

            return


# ---------------------------------------------------------
# SUCCESSFUL SCAN STORAGE
# ---------------------------------------------------------

def save_successful_scan(
    task_data,
    worker_id,
    result,
    assessment,
):

    db = SessionLocal()

    try:

        with db.begin():

            task = db.execute(
                select(MonitoringTask)
                .where(
                    MonitoringTask.id == task_data["id"]
                )
                .with_for_update()
            ).scalar_one_or_none()

            now = utc_now()

            if (
                task is None
                or task.status != "RUNNING"
                or task.locked_by != worker_id
                or task.locked_until is None
                or task.locked_until <= now
            ):
                return False

            previous_histories = db.execute(
                select(ScanHistory)
                .where(
                    ScanHistory.hostname == task.hostname,
                    ScanHistory.port == task.port,
                    ScanHistory.connection_mode == task.connection_mode,
                    ScanHistory.starttls_protocol == task.starttls_protocol,
                    ScanHistory.ca_bundle_id == task.ca_bundle_id,
                    ScanHistory.scan_status == "SUCCESS",
                )
                .order_by(
                    ScanHistory.scanned_at.desc(),
                    ScanHistory.id.desc(),
                )
                .limit(10)
            ).scalars().all()

            previous_scan_results = [
                history.scan_result
                for history in previous_histories
                if isinstance(history.scan_result, dict)
            ]

            anomaly_findings = detect_tls_anomalies(
                result,
                previous_scan_results,
            )

            result["anomaly_findings"] = anomaly_findings

            result["security_assessment"] = assessment

            combined_findings = (
                list(assessment.get("findings", []))
                + anomaly_findings
            )

            history = ScanHistory(
                hostname=task.hostname,
                port=task.port,
                connection_mode=task.connection_mode,
                starttls_protocol=task.starttls_protocol,
                ca_bundle_id=task.ca_bundle_id,
                security_score=assessment["security_score"],
                risk_level=assessment["risk_level"],
                scan_status=result["scan_status"],
                scan_result=result,
            )

            db.add(history)

            db.flush()

            generate_alerts(
                db,
                task.hostname,
                task.port,
                history.id,
                combined_findings,
                task.connection_mode,
                task.starttls_protocol,
                task.ca_bundle_id,
            )

            if task.monitored_domain_id is not None:

                domain = db.get(
                    MonitoredDomain,
                    task.monitored_domain_id,
                )

                if domain is not None:
                    domain.last_scanned_at = now

            task.status = "SUCCEEDED"
            task.completed_at = now
            task.locked_by = None
            task.locked_until = None
            task.last_error = None
            task.updated_at = now

        SUCCESSFUL_SCANS.inc()
        TASKS_COMPLETED.inc()

        print(
            f"WORKER {worker_id}: "
            f"TASK {task_data['id']} SUCCEEDED",
            flush=True,
        )

        return True

    finally:
        db.close()


# ---------------------------------------------------------
# FAILED SCAN STORAGE
# ---------------------------------------------------------

def save_failed_scan(
    task_id,
    worker_id,
    error,
):

    db = SessionLocal()
    task_outcome = None

    try:

        with db.begin():

            task = db.execute(
                select(MonitoringTask)
                .where(MonitoringTask.id == task_id)
                .with_for_update()
            ).scalar_one_or_none()

            now = utc_now()

            if (
                task is None
                or task.status != "RUNNING"
                or task.locked_by != worker_id
                or task.locked_until is None
                or task.locked_until <= now
            ):
                return False

            task.last_error = str(error)[:2000]

            task.locked_by = None
            task.locked_until = None
            task.updated_at = now

            if task.attempts >= task.max_attempts:

                task.status = "FAILED"
                task.completed_at = now
                task_outcome = "FAILED"

                print(
                    f"TASK {task.id}: MAXIMUM ATTEMPTS REACHED",
                    flush=True,
                )

            else:

                retry_time = calculate_retry_time(
                    task.attempts
                )

                task.status = "RETRY_WAIT"
                task.available_at = retry_time
                task_outcome = "RETRY_WAIT"

                create_retry_event(
                    db,
                    task,
                    retry_time,
                )

                print(
                    f"TASK {task.id}: RETRY SCHEDULED AT "
                    f"{retry_time.isoformat()}",
                    flush=True,
                )

        FAILED_SCANS.inc()

        if task_outcome == "FAILED":
            TASKS_PERMANENTLY_FAILED.inc()
        elif task_outcome == "RETRY_WAIT":
            TASKS_RETRIED.inc()

        return True

    finally:
        db.close()


# ---------------------------------------------------------
# TASK EXECUTION
# ---------------------------------------------------------

def execute_task(task_id):

    claim_status, task_data = claim_task(task_id)

    if claim_status != "CLAIMED":

        print(
            f"TASK {task_id}: {claim_status}",
            flush=True,
        )

        return

    TASKS_CLAIMED.inc()
    TASKS_IN_PROGRESS.inc()

    stop_event = threading.Event()

    lease_lost_event = threading.Event()

    heartbeat_thread = threading.Thread(
        target=heartbeat_loop,
        args=(
            task_id,
            WORKER_ID,
            stop_event,
            lease_lost_event,
        ),
        name=f"certx-heartbeat-{task_id}",
        daemon=True,
    )

    heartbeat_thread.start()

    start_time = perf_counter()

    TOTAL_SCANS.inc()

    try:

        test_pause_seconds = float(
            os.getenv(
                "CERTX_TEST_PAUSE_AFTER_CLAIM_SECONDS",
                "0",
            )
        )

        if test_pause_seconds > 0:

            print(
                f"TASK {task_id}: CLAIMED BY {WORKER_ID}. "
                f"TEST PAUSE: {test_pause_seconds} SECONDS.",
                flush=True,
            )

            time.sleep(test_pause_seconds)

        result = scan_certificate(
            task_data["hostname"],
            task_data["port"],
            connection_mode=task_data["connection_mode"],
            starttls_protocol=task_data["starttls_protocol"],
            ca_bundle_id=task_data["ca_bundle_id"],
        )

        assessment = assess_certificate(result)

        if lease_lost_event.is_set():

            print(
                f"TASK {task_id}: WORKER LOST TASK LEASE",
                flush=True,
            )

            return

        saved = save_successful_scan(
            task_data,
            WORKER_ID,
            result,
            assessment,
        )

        if not saved:

            print(
                f"TASK {task_id}: WORKER LOST TASK LEASE",
                flush=True,
            )

    except Exception as error:

        print(
            f"TASK {task_id}: SCAN ERROR: {error}",
            flush=True,
        )

        if lease_lost_event.is_set():

            print(
                f"TASK {task_id}: "
                "WORKER LOST TASK LEASE; FAILED RESULT NOT SAVED",
                flush=True,
            )

        else:

            save_failed_scan(
                task_id,
                WORKER_ID,
                error,
            )

    finally:

        stop_event.set()

        heartbeat_thread.join(
            timeout=HEARTBEAT_INTERVAL_SECONDS + 2
        )

        execution_duration = perf_counter() - start_time

        SCAN_DURATION.observe(execution_duration)
        TASK_EXECUTION_DURATION.observe(execution_duration)

        TASKS_IN_PROGRESS.dec()


# ---------------------------------------------------------
# EXPIRED TASK RECOVERY
# ---------------------------------------------------------

def recover_expired_tasks():

    db = SessionLocal()

    recovered_count = 0
    retry_count = 0
    permanent_failure_count = 0

    try:

        with db.begin():

            now = utc_now()

            expired_tasks = db.execute(
                select(MonitoringTask)
                .where(
                    MonitoringTask.status == "RUNNING",
                    or_(
                        MonitoringTask.locked_until.is_(None),
                        MonitoringTask.locked_until <= now,
                    ),
                )
                .order_by(MonitoringTask.id)
                .limit(MAX_RECOVERY_BATCH)
                .with_for_update(skip_locked=True)
            ).scalars().all()

            for task in expired_tasks:

                task.locked_by = None
                task.locked_until = None
                task.updated_at = now

                if task.attempts >= task.max_attempts:

                    task.status = "FAILED"
                    task.completed_at = now
                    permanent_failure_count += 1

                    task.last_error = (
                        task.last_error
                        or "Worker lease expired; "
                        "maximum attempts reached."
                    )

                else:

                    retry_time = calculate_retry_time(
                        task.attempts
                    )

                    task.status = "RETRY_WAIT"
                    retry_count += 1

                    task.available_at = retry_time

                    task.last_error = (
                        task.last_error
                        or "Worker lease expired; "
                        "task recovered."
                    )

                    create_retry_event(
                        db,
                        task,
                        retry_time,
                    )

                recovered_count += 1

        if retry_count:
            TASKS_RETRIED.inc(retry_count)

        if permanent_failure_count:
            TASKS_PERMANENTLY_FAILED.inc(permanent_failure_count)

        if recovered_count:

            print(
                f"RECOVERED EXPIRED TASKS: {recovered_count}",
                flush=True,
            )

        return recovered_count

    finally:
        db.close()


# ---------------------------------------------------------
# BACKGROUND MESSAGE PROCESSING
# ---------------------------------------------------------

def process_message_in_background(
    connection,
    channel,
    delivery_tag,
    task_id,
):

    try:

        print(
            f"TASK {task_id}: BACKGROUND PROCESSING STARTED",
            flush=True,
        )

        execute_task(task_id)

        schedule_acknowledgement(
            connection,
            channel,
            delivery_tag,
        )

        print(
            f"TASK {task_id}: ACKNOWLEDGEMENT SCHEDULED",
            flush=True,
        )

    except Exception as error:

        print(
            f"TASK {task_id}: WORKER PROCESSING ERROR: {error}",
            flush=True,
        )

        schedule_rejection(
            connection,
            channel,
            delivery_tag,
        )


def handle_message(
    connection,
    channel,
    method,
    body,
):

    try:

        message = json.loads(
            body.decode("utf-8")
        )

        task_id = message.get("task_id")

        if (
            not isinstance(task_id, int)
            or isinstance(task_id, bool)
            or task_id <= 0
        ):

            raise ValueError(
                "Invalid task ID in message."
            )

    except Exception as error:

        print(
            f"INVALID WORKER MESSAGE: {error}",
            flush=True,
        )

        channel.basic_nack(
            delivery_tag=method.delivery_tag,
            requeue=False,
        )

        return

    processing_thread = threading.Thread(
        target=process_message_in_background,
        args=(
            connection,
            channel,
            method.delivery_tag,
            task_id,
        ),
        name=f"certx-task-{task_id}",
        daemon=True,
    )

    processing_thread.start()


# ---------------------------------------------------------
# WORKER MAIN LOOP
# ---------------------------------------------------------

def start_worker():

    start_http_server(
        port=8001,
        addr="0.0.0.0",
    )

    print(
        "WORKER PROMETHEUS METRICS: "
        "http://localhost:8001/metrics",
        flush=True,
    )

    print(
        "CERTX MONITORING WORKER STARTED",
        flush=True,
    )

    print(
        "WORKER ID:",
        WORKER_ID,
        flush=True,
    )

    print(
        "QUEUE:",
        QUEUE_NAME,
        flush=True,
    )

    print(
        "LEASE HEARTBEAT INTERVAL:",
        HEARTBEAT_INTERVAL_SECONDS,
        "SECONDS",
        flush=True,
    )

    print(
        "RABBITMQ HEARTBEAT:",
        "60 SECONDS",
        flush=True,
    )

    print(
        "TASK EXECUTION MODE: BACKGROUND THREAD",
        flush=True,
    )

    reconnect_delay = 2
    max_reconnect_delay = 60
    stable_connection_seconds = 60

    while True:

        connection = None
        channel = None
        should_reconnect = False
        connected_at = None

        try:

            print(
                "CONNECTING TO RABBITMQ...",
                flush=True,
            )

            connection, channel = create_rabbitmq_connection()

            connected_at = time.monotonic()

            print(
                "RABBITMQ CONNECTION ESTABLISHED",
                flush=True,
            )

            for method, properties, body in channel.consume(
                queue=QUEUE_NAME,
                auto_ack=False,
                inactivity_timeout=5,
            ):

                if method is not None:

                    handle_message(
                        connection,
                        channel,
                        method,
                        body,
                    )

                try:

                    recover_expired_tasks()

                except SQLAlchemyError as error:

                    print(
                        "DATABASE ERROR DURING TASK RECOVERY: "
                        f"{error}",
                        flush=True,
                    )

            print(
                "RABBITMQ CONSUMER LOOP ENDED.",
                flush=True,
            )

            should_reconnect = True

        except KeyboardInterrupt:

            print(
                "\nWORKER STOPPING...",
                flush=True,
            )

            break

        except (
            pika.exceptions.ProbableAuthenticationError,
            pika.exceptions.ProbableAccessDeniedError,
            pika.exceptions.IncompatibleProtocolError,
        ) as error:

            print(
                "FATAL RABBITMQ CONFIGURATION ERROR: "
                f"{error}",
                flush=True,
            )

            raise

        except (pika.exceptions.AMQPError, OSError) as error:

            print(
                f"RABBITMQ CONNECTION ERROR: {error}",
                flush=True,
            )

            should_reconnect = True

        finally:

            if channel is not None:

                try:
                    if channel.is_open:
                        channel.cancel()

                except Exception as error:
                    print(
                        "RABBITMQ CHANNEL CLEANUP ERROR: "
                        f"{error}",
                        flush=True,
                    )

            if connection is not None:

                try:
                    if connection.is_open:
                        connection.close()

                except Exception as error:
                    print(
                        "RABBITMQ CONNECTION CLEANUP ERROR: "
                        f"{error}",
                        flush=True,
                    )

        if not should_reconnect:
            break

        if (
            connected_at is not None
            and time.monotonic() - connected_at
            >= stable_connection_seconds
        ):

            reconnect_delay = 2

        print(
            "RABBITMQ RECONNECTING IN "
            f"{reconnect_delay} SECONDS...",
            flush=True,
        )

        try:
            time.sleep(reconnect_delay)

        except KeyboardInterrupt:

            print(
                "\nWORKER STOPPING...",
                flush=True,
            )

            break

        reconnect_delay = min(
            reconnect_delay * 2,
            max_reconnect_delay,
        )


    print(
        "WORKER STOPPED",
        flush=True,
    )


if __name__ == "__main__":

    start_worker()
