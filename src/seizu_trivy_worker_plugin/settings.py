"""Settings, read from the environment of Seizu's web and Temporal worker services."""

import os

from seizu_trivy_worker_plugin.payloads import MAX_SCAN_AGE_HOURS


def _int(name: str, default: int, minimum: int = 1, maximum: int | None = None) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = minimum - 1
    if value < minimum or (maximum is not None and value > maximum):
        limit = f"at least {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        raise ValueError(f"{name} must be a whole number, {limit}, not {raw!r}")
    return value


def task_queue() -> str:
    """The task queue the Trivy worker polls. Set the same value on the worker."""
    return os.environ.get("TRIVY_TASK_QUEUE", "").strip() or "seizu-trivy"


def scan_timeout_seconds() -> int:
    """Default limit for one image; an activity's ``timeout_minutes`` overrides it."""
    return _int("TRIVY_SCAN_TIMEOUT_SECONDS", 900)


def queue_wait_seconds() -> int:
    """How long a scan may wait for a Trivy worker to pick it up."""
    return _int("TRIVY_QUEUE_WAIT_SECONDS", 1800)


def retry_attempts() -> int:
    """Attempts for one image. A refused image is never retried."""
    return _int("TRIVY_SCAN_RETRY_ATTEMPTS", 3)


def parallel_scans() -> int:
    """Scans one activity gives to workers at once. A worker runs one at a time."""
    return _int("TRIVY_PARALLEL_SCANS", 1)


def rescan_after_hours() -> int:
    """Default for how recent a scan must be to skip its image. 0 skips none.

    Below 24, so that a daily scan covers every image each day: an image is scanned
    some time after its run starts, so less than a day passes before the next run.
    """
    return _int("TRIVY_RESCAN_AFTER_HOURS", 20, minimum=0, maximum=MAX_SCAN_AGE_HOURS)


def full_scan_after_hours() -> int:
    """Default for how recent a full scan must be to scan its image from the saved SBOM.

    0 scans every image in full. Below a week, for the reason above.
    """
    return _int("TRIVY_FULL_SCAN_AFTER_HOURS", 160, minimum=0, maximum=MAX_SCAN_AGE_HOURS)


def validate() -> None:
    """Raise on an invalid value, at startup rather than in a request or a run."""
    scan_timeout_seconds()
    queue_wait_seconds()
    retry_attempts()
    parallel_scans()
    rescan_after_hours()
    full_scan_after_hours()
