
import os
import sys
import time
import signal

from datetime import datetime, timezone
from pathlib import Path
from threading import Event


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

load_dotenv(PROJECT_ROOT / ".env")

from certx.services.outbox_publisher import publish_pending_events


POLL_INTERVAL_SECONDS = float(
    os.getenv("OUTBOX_POLL_INTERVAL_SECONDS", "3")
)

if POLL_INTERVAL_SECONDS <= 0:
    raise ValueError(
        "OUTBOX_POLL_INTERVAL_SECONDS must be greater than zero."
    )


shutdown_event = Event()


def log(message):

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    print(
        f"[{timestamp}] {message}",
        flush=True
    )


def request_shutdown(signum, frame):

    log(
        f"SHUTDOWN SIGNAL RECEIVED: {signum}"
    )

    shutdown_event.set()


def run_dispatcher():

    signal.signal(
        signal.SIGINT,
        request_shutdown
    )

    if hasattr(signal, "SIGTERM"):

        signal.signal(
            signal.SIGTERM,
            request_shutdown
        )

    log("CERTX OUTBOX DISPATCHER STARTED")

    log(
        f"POLL INTERVAL: "
        f"{POLL_INTERVAL_SECONDS} seconds"
    )

    while not shutdown_event.is_set():

        cycle_started = time.perf_counter()

        try:

            published_count = publish_pending_events()

            if published_count > 0:

                log(
                    f"DISPATCH CYCLE COMPLETE: "
                    f"{published_count} EVENT(S) PUBLISHED"
                )

        except Exception as error:

            log(
                f"DISPATCH CYCLE FAILED: "
                f"{type(error).__name__}: {error}"
            )

            log(
                "THE DISPATCHER WILL RETRY "
                "AFTER THE NEXT POLLING INTERVAL."
            )

        elapsed = (
            time.perf_counter() - cycle_started
        )

        remaining = max(
            0,
            POLL_INTERVAL_SECONDS - elapsed
        )

        if remaining > 0:

            shutdown_event.wait(remaining)

    log("CERTX OUTBOX DISPATCHER STOPPED CLEANLY")


if __name__ == "__main__":

    try:

        run_dispatcher()

    except KeyboardInterrupt:

        shutdown_event.set()

        log(
            "CERTX OUTBOX DISPATCHER INTERRUPTED"
        )
