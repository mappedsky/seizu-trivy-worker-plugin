"""The ``trivy_image_scan`` activity's configuration and input.

Which registries may be scanned and where reports go are settings of the worker,
which holds the credentials for both. Neither is a field here, and a run cannot
name them.
"""

from typing import Any

from reporting.workflow_plugins import ActionConfigFieldDef, WorkflowConfigError, WorkflowInputContext

from seizu_trivy_worker_plugin import settings
from seizu_trivy_worker_plugin.payloads import TrivyScanInput

IMAGE_COLUMN = "image"
_MAX_TIMEOUT_MINUTES = 24 * 60
# The result has an entry for every image, and Temporal refuses a payload over 2 MB.
MAX_IMAGES = 1000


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
    ]


def validate_config(action_config: dict[str, Any]) -> str | None:
    """Why a submitted config cannot be saved, or None."""
    timeout_minutes = action_config.get("timeout_minutes")
    if timeout_minutes is None:
        return None
    if not isinstance(timeout_minutes, (int, float)) or isinstance(timeout_minutes, bool):
        return "'timeout_minutes' must be a number"
    if not 1 <= timeout_minutes <= _MAX_TIMEOUT_MINUTES:
        return f"'timeout_minutes' must be between 1 and {_MAX_TIMEOUT_MINUTES}"
    return None


def _images(rows: list[dict[str, Any]]) -> list[str]:
    """The images to scan, each once, in the order of the rows."""
    images: dict[str, None] = {}
    for number, row in enumerate(rows, start=1):
        image = row.get(IMAGE_COLUMN)
        if not isinstance(image, str) or not image.strip():
            raise WorkflowConfigError(
                f"Input row {number} has no '{IMAGE_COLUMN}'. Every row must name a container image, such as"
                " registry.example.com/app@sha256:…"
            )
        images[image.strip()] = None
    return list(images)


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
    if len(images) > MAX_IMAGES:
        raise WorkflowConfigError(
            f"The input names {len(images)} images, and one scan takes at most {MAX_IMAGES}."
            " Split them between workflows"
        )
    return TrivyScanInput(
        scheduled_query_id=context.scheduled_query_id,
        images=images,
        activity_task_queue=settings.task_queue(),
        scan_timeout_seconds=int(timeout_minutes * 60) if timeout_minutes else settings.scan_timeout_seconds(),
        queue_wait_seconds=settings.queue_wait_seconds(),
        retry_attempts=settings.retry_attempts(),
        parallel_scans=settings.parallel_scans(),
    )
