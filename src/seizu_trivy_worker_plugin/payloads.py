"""Workflow and activity payloads.

Standard library only: Temporal's workflow sandbox and the worker import this
module. The two can have different versions of it, and every payload is durable
history, so fields are only ever added, with defaults.

Temporal drops a field the receiver does not declare, without an error. A field an
older worker must not ignore therefore needs a new activity name, which that worker
refuses.
"""

from dataclasses import dataclass, field
from enum import StrEnum

SCAN_IMAGE_ACTIVITY = "scan_container_image"
# Whether the worker may scan each image, without scanning it.
AUTHORIZE_IMAGES_ACTIVITY = "authorize_container_images"
# Which one platform's image each name stands for, as its registry says now.
RESOLVE_IMAGES_ACTIVITY = "resolve_container_images"
# These run in Seizu's Temporal worker, not the Trivy worker.
FIND_RECENT_SCANS_ACTIVITY = "trivy_find_recent_scans"
RECORD_SCAN_ACTIVITY = "trivy_record_scan"
# Failed and refused images too, which a worker without this activity must not take for completed.
RECORD_ATTEMPT_ACTIVITY = "trivy_record_attempt"
DELETE_OLD_RECORDS_ACTIVITY = "trivy_delete_old_records"

# The longest an activity may go without a scan, or a full scan, of an image. Records of
# older scans are deleted.
MAX_SCAN_AGE_HOURS = 365 * 24

# ``ApplicationError.type`` values the worker raises.
# The worker will not scan the image, now or later: not a valid reference, in a
# registry it does not allow, without the platform asked for, or over its size limits.
# Never retried.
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
# Not scanned: its last scan is recent enough.
IMAGE_SKIPPED = "skipped"


class ScanReason(StrEnum):
    """Why an image was refused or could not be scanned.

    Stored, and copied into the graph: add values, and never rename one. The worker sends it
    as the first detail of an ``ApplicationError``, or beside the error in an answer.
    """

    # Refused.
    REGISTRY_NOT_ALLOWED = "registry_not_allowed"
    PLATFORM_NOT_AVAILABLE = "platform_not_available"
    # The image or platform is not one, whatever a registry has.
    INVALID_REFERENCE = "invalid_reference"
    IMAGE_TOO_LARGE = "image_too_large"
    # Or its SBOM.
    REPORT_TOO_LARGE = "report_too_large"
    # Failed. The registry did not say what the name stands for.
    LOOKUP_FAILED = "lookup_failed"
    TIMED_OUT = "timed_out"
    # Any other failure.
    SCAN_FAILED = "scan_failed"


def known_reason(value: object) -> str:
    """``value`` if it is a :class:`ScanReason`, and "" for anything else, such as a newer worker's."""
    return value if isinstance(value, str) and value in set(ScanReason) else ""


# TrivyScanResult.status values.
STATUS_COMPLETED = "completed"
STATUS_COMPLETED_WITH_ERRORS = "completed_with_errors"


@dataclass
class TrivyImageScanResult:
    image: str
    status: str  # completed | failed | refused | skipped
    # The digest of the image scanned: for a multi-platform one, that of the platform's image.
    digest: str = ""
    # Where the report is, relative to the worker's results location.
    report: str = ""
    # Vulnerabilities found, by severity. A skipped image has those of its last scan.
    vulnerabilities: dict[str, int] = field(default_factory=dict)
    duration_seconds: float = 0.0
    # Why the scan failed or was refused, in words.
    error: str = ""
    # When the scan's report was saved, in ISO 8601. A skipped image has its last scan's.
    scanned_at: str = ""
    # The packages came from the image's saved SBOM, not from its registry.
    from_sbom: bool = False
    # This full scan's SBOM was saved, for later scans to use.
    sbom_saved: bool = False
    # The platform scanned, such as linux/amd64, if ``image`` names several. The one asked for, if none was chosen.
    platform: str = ""
    # As ``error``: a ScanReason, or empty if the worker gave none.
    reason: str = ""


@dataclass
class TrivyScanResult:
    # Failed and refused images, then completed and then skipped ones, as many as fit in one payload.
    images: list[TrivyImageScanResult] = field(default_factory=list)
    status: str = STATUS_COMPLETED
    # These count every image, listed above or not.
    images_total: int = 0
    images_completed: int = 0
    images_failed: int = 0
    images_refused: int = 0
    images_omitted: int = 0
    vulnerabilities: dict[str, int] = field(default_factory=dict)
    images_skipped: int = 0
    # Of the completed ones, those matched from their saved SBOM.
    images_from_sbom: int = 0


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
    # As ``TrivyScanInput.platforms``, for ``failed``.
    failed_platforms: list[str] = field(default_factory=list)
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
    # An image scanned less than this long ago is skipped. 0 scans every image.
    rescan_after_seconds: int = 0
    # An image scanned in full less than this long ago is scanned again from its saved
    # SBOM. 0 scans every image in full.
    full_scan_after_seconds: int = 0
    # The platform to scan of each of ``images``, in their order, such as linux/arm64. An
    # empty one leaves it to the worker, and an empty list does so for every image.
    platforms: list[str] = field(default_factory=list)


@dataclass
class TrivyImageScanInput:
    image: str
    # The worker stops Trivy itself after this long; the activity's start-to-close
    # timeout is set above it.
    timeout_seconds: int = 900
    # Match the image's saved SBOM with the current vulnerabilities, if there is one.
    # An older worker ignores this and scans in full, which is slower and as good.
    use_sbom: bool = False


@dataclass
class TrivyAuthorizeImagesInput:
    images: list[str] = field(default_factory=list)


@dataclass
class TrivyAuthorizeImagesResult:
    # Only these may be reported on without a scan.
    allowed: list[str] = field(default_factory=list)
    # The others, and why the worker refuses each.
    refused: dict[str, str] = field(default_factory=dict)
    # A ScanReason for each of ``refused``.
    reasons: dict[str, str] = field(default_factory=dict)


@dataclass
class TrivyResolveImagesInput:
    images: list[str] = field(default_factory=list)
    # One for each image, as in ``TrivyScanInput``.
    platforms: list[str] = field(default_factory=list)
    # The worker answers within this time, with an error for each image it did not get to.
    timeout_seconds: int = 480


@dataclass
class TrivyResolvedImage:
    # The image to scan, named by the digest of one platform's image. Empty if there is none.
    image: str = ""
    # The digest of ``image``. Without one, that of what the name stands for, if known.
    digest: str = ""
    # The platform chosen, if the name stands for several.
    platform: str = ""
    # Why there is no image to scan.
    error: str = ""
    # The worker would say the same every time.
    refused: bool = False
    # As ``error``: a ScanReason.
    reason: str = ""
    # The time was up before the worker began with this image.
    not_reached: bool = False


@dataclass
class TrivyResolveImagesResult:
    """One answer for every image, in their order."""

    images: list[TrivyResolvedImage] = field(default_factory=list)


@dataclass
class TrivyScanBatchResult:
    """One result for every image of a batch, in their order."""

    images: list[TrivyImageScanResult] = field(default_factory=list)


@dataclass
class TrivyRecordAttemptInput:
    # Completed, failed or refused.
    result: TrivyImageScanResult
    # When the attempt ended, in ISO 8601, by the clock that times every attempt.
    attempted_at: str
    # The platform that was asked for with ``result.image``, which can be another than the one
    # found or none. Empty if the scan named none.
    requested_platform: str = ""


@dataclass
class TrivyRecentScansInput:
    images: list[str] = field(default_factory=list)
    # Skip an image whose last scan is newer. 0 skips none.
    max_age_seconds: int = 0
    # Use the SBOM of an image whose last full scan is newer. 0 uses none.
    max_sbom_age_seconds: int = 0


@dataclass
class TrivyRecentScansResult:
    # A result for each image to skip, if the worker may still scan it.
    skipped: list[TrivyImageScanResult] = field(default_factory=list)
    # The other images whose saved SBOM is recent enough.
    use_sbom: list[str] = field(default_factory=list)
