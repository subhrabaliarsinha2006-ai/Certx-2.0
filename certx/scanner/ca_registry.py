
import os
import re

from pathlib import Path

import certifi

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]

load_dotenv(PROJECT_ROOT / ".env")


def get_ca_bundle_path(ca_bundle_id=None):
    """
    Return the path to an approved CA trust bundle.

    No ID means the default certifi trust store.
    Custom bundles must be configured server-side.
    """

    if ca_bundle_id is None:
        return certifi.where()

    if not isinstance(ca_bundle_id, str):
        raise ValueError("CA bundle ID must be a string.")

    bundle_id = ca_bundle_id.strip().upper()

    if not re.fullmatch(r"[A-Z0-9_]{1,50}", bundle_id):
        raise ValueError("Invalid CA bundle ID.")

    environment_variable = f"CERTX_CA_BUNDLE_{bundle_id}"

    configured_path = os.getenv(environment_variable)

    if not configured_path:
        raise ValueError(
            f"CA bundle '{bundle_id}' is not configured."
        )

    path = Path(configured_path).expanduser()

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(
            f"Configured CA bundle '{bundle_id}' does not exist."
        )

    if not path.is_file():
        raise ValueError(
            f"Configured CA bundle '{bundle_id}' is not a file."
        )

    if not os.access(path, os.R_OK):
        raise ValueError(
            f"Configured CA bundle '{bundle_id}' is not readable."
        )

    return str(path)
