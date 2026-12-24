"""The ``trivy_image_scan`` activity's configuration and input.

Which registries may be scanned and where reports go are settings of the worker,
which holds the credentials for both. Neither is a field here, and a run cannot
name them.
"""

from typing import Any

from reporting.workflow_plugins import ActionConfigFieldDef, WorkflowConfigError, WorkflowInputContext

from seizu_trivy_worker_plugin import settings
from seizu_trivy_worker_plugin.payloads import MAX_SCAN_AGE_HOURS, TrivyScanInput

IMAGE_COLUMN = "image"
PLATFORM_COLUMN = "platform"
_MAX_TIMEOUT_MINUTES = 24 * 60


def config_fields() -> list[ActionConfigFieldDef]:
    return [
        ActionConfigFieldDef(
            name="timeout_minutes",
            label="Per-image timeout (minutes)",
            type="number",
            required=False,
            default=min(max(1, settings.scan_timeout_seconds() // 60), _MAX_TIMEOUT_MINUTES),
            minimum=1,
            maximum=_MAX_TIMEOUT_MINUTES,
            description="Maximum time to download and scan one image.",
        ),
        ActionConfigFieldDef(
            name="rescan_after_hours",
            label="Rescan after (hours)",
            type="number",
            required=False,
            default=settings.rescan_after_hours(),
            minimum=0,
            maximum=MAX_SCAN_AGE_HOURS,
            description=(
                "Skip an image that any workflow scanned within this many hours. Keep it a few hours below the"
                " time between runs, such as 20 for a daily run. 0 scans every image every time. An image"
                " named by tag is skipped if the tag still stands for the image last scanned."
            ),
        ),
        ActionConfigFieldDef(
            name="full_scan_after_hours",
            label="Full scan after (hours)",
            type="number",
            required=False,
            default=settings.full_scan_after_hours(),
            minimum=0,
            maximum=MAX_SCAN_AGE_HOURS,
            description=(
                "Until then, scan an image again from its saved package list (SBOM), without downloading it."
                " That finds new vulnerabilities in the packages already listed. 0 scans every image in full."
            ),
        ),
    ]


def _number_error(action_config: dict[str, Any], name: str, minimum: int, maximum: int) -> str | None:
    value = action_config.get(name)
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return f"'{name}' must be a number"
    if not minimum <= value <= maximum:
        return f"'{name}' must be between {minimum} and {maximum}"
    return None


def validate_config(action_config: dict[str, Any]) -> str | None:
    """Why a submitted config cannot be saved, or None."""
    return (
        _number_error(action_config, "timeout_minutes", 1, _MAX_TIMEOUT_MINUTES)
        or _number_error(action_config, "rescan_after_hours", 0, MAX_SCAN_AGE_HOURS)
        or _number_error(action_config, "full_scan_after_hours", 0, MAX_SCAN_AGE_HOURS)
    )


def _images(rows: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """The images to scan and the platform of each, if given. Each pair once, in the order of the rows."""
    images: dict[tuple[str, str], None] = {}
    for number, row in enumerate(rows, start=1):
        image = row.get(IMAGE_COLUMN)
        if not isinstance(image, str) or not image.strip():
            raise WorkflowConfigError(
                f"Input row {number} has no '{IMAGE_COLUMN}'. Every row must name a container image, such as"
                " registry.example.com/app@sha256:…"
            )
        # Null when the graph does not know it, such as for a container whose node was not synced.
        platform = row.get(PLATFORM_COLUMN)
        if platform is None:
            platform = ""
        if not isinstance(platform, str):
            raise WorkflowConfigError(
                f"Input row {number} has a '{PLATFORM_COLUMN}' that is not text. Name one platform, such as linux/arm64"
            )
        images[image.strip(), platform.strip()] = None
    return list(images)


def _seconds(action_config: dict[str, Any], name: str, default_hours: int) -> int:
    hours = action_config.get(name)
    return int((default_hours if hours is None else hours) * 3600)


def build_input(context: WorkflowInputContext) -> TrivyScanInput:
    if error := validate_config(context.action_config):
        raise WorkflowConfigError(error)
    timeout_minutes = context.action_config.get("timeout_minutes")
    images = _images(context.rows)
    if not images:
        raise WorkflowConfigError(
            "The input has no rows to scan. Each row, or its 'details' value unless the activity reads another"
            f" one, must be a map with an '{IMAGE_COLUMN}'"
        )
    return TrivyScanInput(
        scheduled_query_id=context.scheduled_query_id,
        images=[image for image, _ in images],
        platforms=[platform for _, platform in images],
        activity_task_queue=settings.task_queue(),
        scan_timeout_seconds=int(timeout_minutes * 60) if timeout_minutes else settings.scan_timeout_seconds(),
        queue_wait_seconds=settings.queue_wait_seconds(),
        retry_attempts=settings.retry_attempts(),
        parallel_scans=settings.parallel_scans(),
        rescan_after_seconds=_seconds(context.action_config, "rescan_after_hours", settings.rescan_after_hours()),
        full_scan_after_seconds=_seconds(
            context.action_config, "full_scan_after_hours", settings.full_scan_after_hours()
        ),
    )
