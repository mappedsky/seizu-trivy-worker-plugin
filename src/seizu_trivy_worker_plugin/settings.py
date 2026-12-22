"""Settings, read from the environment of Seizu's web and Temporal worker services."""

import os


def _positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, not {raw!r}")
    return value


def task_queue() -> str:
    """The task queue the Trivy worker polls. Set the same value on the worker."""
    return os.environ.get("TRIVY_TASK_QUEUE", "").strip() or "seizu-trivy"


def scan_timeout_seconds() -> int:
    """Default limit for one image; an activity's ``timeout_minutes`` overrides it."""
    return _positive_int("TRIVY_SCAN_TIMEOUT_SECONDS", 900)


def queue_wait_seconds() -> int:
    """How long a scan may wait for a Trivy worker to pick it up."""
    return _positive_int("TRIVY_QUEUE_WAIT_SECONDS", 1800)


def retry_attempts() -> int:
    """Attempts for one image. A refused image is never retried."""
    return _positive_int("TRIVY_SCAN_RETRY_ATTEMPTS", 3)


def parallel_scans() -> int:
    """Scans one activity gives to workers at once. A worker runs one at a time."""
    return _positive_int("TRIVY_PARALLEL_SCANS", 1)


def validate() -> None:
    """Raise on an invalid value, at startup rather than in a request or a run."""
    scan_timeout_seconds()
    queue_wait_seconds()
    retry_attempts()
    parallel_scans()
