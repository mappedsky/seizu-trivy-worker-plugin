"""Workflow and activity payloads.

Standard library only: Temporal's workflow sandbox and the worker import this
module. The two can have different versions of it, and every payload is durable
history, so fields are only ever added, with defaults.

Temporal drops a field the receiver does not declare, without an error. A field an
older worker must not ignore therefore needs a new activity name, which that worker
refuses.
"""

from dataclasses import dataclass, field

SCAN_IMAGE_ACTIVITY = "scan_container_image"

# ``ApplicationError.type`` values the worker raises.
# The worker will not scan the image, now or later: not a valid reference, in a
# registry it does not allow, a multi-platform index, or over its size limits. Never
# retried.
IMAGE_REFUSED = "TrivyImageRefused"
SCAN_FAILED = "TrivyScanFailed"
# The report could not be written, which would fail every other image too.
REPORT_NOT_SAVED = "TrivyReportNotSaved"
# Raised by the workflow when no worker picks a scan up.
WORKER_UNAVAILABLE = "TrivyWorkerUnavailable"
# Raised by the workflow when an image has no result, which would be a bug.
SCAN_INCOMPLETE = "TrivyScanIncomplete"

# TrivyImageScanResult.status values.
IMAGE_COMPLETED = "completed"
IMAGE_FAILED = "failed"
IMAGE_NOT_ALLOWED = "refused"

# TrivyScanResult.status values.
STATUS_COMPLETED = "completed"
STATUS_COMPLETED_WITH_ERRORS = "completed_with_errors"


@dataclass
class TrivyImageScanResult:
    image: str
    status: str  # completed | failed | refused
    # The image's digest, as the registry resolved it.
    digest: str = ""
    # Where the report is, relative to the worker's results location.
    report: str = ""
    # Vulnerabilities found, by severity.
    vulnerabilities: dict[str, int] = field(default_factory=dict)
    duration_seconds: float = 0.0
    # Why the scan failed.
    error: str = ""


@dataclass
class TrivyScanResult:
    # Failed and refused images, then completed ones, as many as fit in one payload.
    images: list[TrivyImageScanResult] = field(default_factory=list)
    status: str = STATUS_COMPLETED
    # These count every image, listed above or not.
    images_total: int = 0
    images_completed: int = 0
    images_failed: int = 0
    images_refused: int = 0
    images_omitted: int = 0
    vulnerabilities: dict[str, int] = field(default_factory=dict)


@dataclass
class TrivyScanProgress:
    """What a scan carries to its next run when it continues as a new one."""

    # Images the scan was started with.
    images_requested: int = 0
    attempt: int = 1
    # Batches started, which names them.
    batches: int = 0
    # Images that failed in this pass, for the next one.
    failed: list[str] = field(default_factory=list)
    # The images that are done.
    result: TrivyScanResult = field(default_factory=TrivyScanResult)


@dataclass
class TrivyScanInput:
    scheduled_query_id: str
    images: list[str] = field(default_factory=list)
    # The queue the Trivy worker polls.
    activity_task_queue: str = "seizu-trivy"
    # Limit for one image.
    scan_timeout_seconds: int = 900
    # How long an attempt may wait for a worker to pick it up.
    queue_wait_seconds: int = 1800
    heartbeat_timeout_seconds: int = 120
    # Attempts for one image. Each comes after every other image has had its turn.
    retry_attempts: int = 3
    # The wait before the second attempts; it grows for later ones.
    retry_wait_seconds: int = 30
    # Scans given to workers at once.
    parallel_scans: int = 1
    # Set by the scan itself; ``images`` are then those still to do in this pass.
    progress: TrivyScanProgress | None = None


@dataclass
class TrivyImageScanInput:
    image: str
    # The worker stops Trivy itself after this long; the activity's start-to-close
    # timeout is set above it.
    timeout_seconds: int = 900


@dataclass
class TrivyScanBatchResult:
    """One result for every image of a batch, in their order."""

    images: list[TrivyImageScanResult] = field(default_factory=list)
