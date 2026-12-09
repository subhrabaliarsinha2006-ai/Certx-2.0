
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, func, select, text, insert

# Resolve project root and make certx importable.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SQLITE_PATH = ROOT / "certx.db"

load_dotenv(ROOT / ".env")

DATABASE_URL = os.environ.get("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing from the environment or .env file."
    )

from certx.models.scan_history import ScanHistory
from certx.models.monitored_domain import MonitoredDomain
from certx.models.alert import Alert


def normalize_datetime(value):
    if value is None:
        return None

    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


def load_sqlite_rows(connection, table_name):
    cursor = connection.execute(
        f"SELECT * FROM {table_name} ORDER BY id"
    )
    return [dict(row) for row in cursor.fetchall()]


def prepare_rows(rows, datetime_columns=(), json_columns=()):
    prepared = []

    for row in rows:
        item = dict(row)

        for column in datetime_columns:
            item[column] = normalize_datetime(item[column])

        for column in json_columns:
            value = item[column]

            if isinstance(value, str):
                item[column] = json.loads(value)

            if item[column] is None:
                raise ValueError(
                    f"Required JSON field {column} cannot be NULL."
                )

        prepared.append(item)

    return prepared


def main():
    if not SQLITE_PATH.exists():
        raise FileNotFoundError(
            f"SQLite database not found: {SQLITE_PATH}"
        )

    sqlite_uri = f"{SQLITE_PATH.as_uri()}?mode=ro"

    sqlite_connection = sqlite3.connect(
        sqlite_uri,
        uri=True
    )
    sqlite_connection.row_factory = sqlite3.Row

    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True
    )

    try:
        print("Reading existing SQLite records...")

        with sqlite_connection:
            sqlite_connection.execute("PRAGMA query_only = ON")

            scans = load_sqlite_rows(
                sqlite_connection, "scan_history"
            )

            domains = load_sqlite_rows(
                sqlite_connection, "monitored_domains"
            )

            alerts = load_sqlite_rows(
                sqlite_connection, "alerts"
            )

        scans = prepare_rows(
            scans,
            datetime_columns=("scanned_at",),
            json_columns=("scan_result",)
        )

        domains = prepare_rows(
            domains,
            datetime_columns=("last_scanned_at", "created_at")
        )

        alerts = prepare_rows(
            alerts,
            datetime_columns=(
                "created_at",
                "acknowledged_at",
                "resolved_at"
            )
        )

        scan_ids = {row["id"] for row in scans}

        for alert in alerts:
            if (
                alert["scan_id"] is not None
                and alert["scan_id"] not in scan_ids
            ):
                raise ValueError(
                    f"Alert {alert['id']} references missing "
                    f"scan ID {alert['scan_id']}."
                )

        print(f"SQLite scan records: {len(scans)}")
        print(f"SQLite monitored domains: {len(domains)}")
        print(f"SQLite alerts: {len(alerts)}")

        tables = [
            ScanHistory.__table__,
            MonitoredDomain.__table__,
            Alert.__table__
        ]

        with engine.begin() as connection:
            for table in tables:
                count = connection.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()

                if count != 0:
                    raise RuntimeError(
                        f"Destination table {table.name} "
                        f"already contains {count} records. "
                        "Import cancelled to prevent duplicates."
                    )

            print("\nPostgreSQL destination is empty.")
            print("Starting transactional data import...")

            if scans:
                connection.execute(
                    insert(ScanHistory.__table__),
                    scans
                )

            if domains:
                connection.execute(
                    insert(MonitoredDomain.__table__),
                    domains
                )

            if alerts:
                connection.execute(
                    insert(Alert.__table__),
                    alerts
                )

            for table_name in (
                "scan_history",
                "monitored_domains",
                "alerts"
            ):
                connection.execute(
                    text(
                        f"""
                        SELECT setval(
                            pg_get_serial_sequence(
                                'public.{table_name}', 'id'
                            ),
                            COALESCE(MAX(id), 1),
                            MAX(id) IS NOT NULL
                        )
                        FROM public.{table_name}
                        """
                    )
                )

        print("\nData import transaction committed successfully.")

        with engine.connect() as connection:
            for table in tables:
                count = connection.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()

                print(
                    f"PostgreSQL {table.name}: {count} records"
                )

        print("\nMIGRATION COMPLETED SUCCESSFULLY.")
        print("Original SQLite database was not modified.")

    finally:
        sqlite_connection.close()
        engine.dispose()


if __name__ == "__main__":
    main()
