"""The image scan workflow.

Deterministic orchestration only: each image is one activity on the Trivy worker's
own task queue. A failed image is recorded and the rest continue. When no worker
answers, or reports cannot be saved, every other image would fail the same way, so
the scan itself fails there with that error.

The workflow type and activity name are durable: running scans and stored workflows
refer to them.
"""

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError, TimeoutType
from temporalio.exceptions import TimeoutError as TemporalTimeoutError

with workflow.unsafe.imports_passed_through():
    from seizu_trivy_worker_plugin.payloads import (
        IMAGE_REFUSED,
        REPORT_NOT_SAVED,
        SCAN_IMAGE_ACTIVITY,
        STATUS_COMPLETED,
        STATUS_COMPLETED_WITH_ERRORS,
        WORKER_UNAVAILABLE,
        TrivyImageScanInput,
        TrivyImageScanResult,
        TrivyScanInput,
        TrivyScanResult,
    )

# Above the worker's own limit for Trivy, for stopping it and saving the report.
_TIMEOUT_MARGIN_SECONDS = 120
# Keep the result of a large scan within Temporal's payload limit. Trivy's error
# starts with what failed and ends with the registry's reason.
_ERROR_HEAD_CHARS = 150
_ERROR_TAIL_CHARS = 350


def _shorten(error: str) -> str:
    if len(error) <= _ERROR_HEAD_CHARS + _ERROR_TAIL_CHARS:
        return error
    return f"{error[:_ERROR_HEAD_CHARS]} … {error[-_ERROR_TAIL_CHARS:]}"


@workflow.defn(name="trivy_image_scan")
class TrivyImageScanWorkflow:
    @workflow.run
    async def run(self, scan: TrivyScanInput) -> TrivyScanResult:
        results: dict[int, TrivyImageScanResult] = {}
        # Shared by the tasks below: each takes the next image when it is free.
        remaining = iter(list(enumerate(scan.images)))

        async def scan_remaining() -> None:
            for index, image in remaining:
                results[index] = await self._scan_image(scan, image)

        tasks = [asyncio.create_task(scan_remaining()) for _ in range(max(1, scan.parallel_scans))]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()

        images = [results[index] for index in range(len(scan.images))]
        failed = sum(result.status != "completed" for result in images)
        workflow.logger.info("Scanned %d images, %d failed", len(images), failed)
        return TrivyScanResult(images=images, status=STATUS_COMPLETED_WITH_ERRORS if failed else STATUS_COMPLETED)

    @staticmethod
    async def _scan_image(scan: TrivyScanInput, image: str) -> TrivyImageScanResult:
        try:
            result: TrivyImageScanResult = await workflow.execute_activity(
                SCAN_IMAGE_ACTIVITY,  # by name: registered on the Trivy worker
                TrivyImageScanInput(image=image, timeout_seconds=scan.scan_timeout_seconds),
                result_type=TrivyImageScanResult,
                task_queue=scan.activity_task_queue,
                # Bounds the wait for a worker on every attempt.
                schedule_to_start_timeout=timedelta(seconds=scan.queue_wait_seconds),
                start_to_close_timeout=timedelta(seconds=scan.scan_timeout_seconds + _TIMEOUT_MARGIN_SECONDS),
                heartbeat_timeout=timedelta(seconds=scan.heartbeat_timeout_seconds),
                retry_policy=RetryPolicy(
                    maximum_attempts=max(1, scan.retry_attempts),
                    non_retryable_error_types=[IMAGE_REFUSED],
                ),
            )
        except ActivityError as exc:
            cause = exc.cause
            if isinstance(cause, TemporalTimeoutError) and cause.type == TimeoutType.SCHEDULE_TO_START:
                raise ApplicationError(
                    f"no Trivy worker picked up a scan from task queue '{scan.activity_task_queue}' within"
                    f" {scan.queue_wait_seconds}s. Check that the worker is running, and that its TRIVY_TASK_QUEUE"
                    " and TEMPORAL_NAMESPACE are Seizu's. If workers are only busy, raise TRIVY_QUEUE_WAIT_SECONDS",
                    type=WORKER_UNAVAILABLE,
                    non_retryable=True,
                ) from None
            if isinstance(cause, ApplicationError) and cause.type == REPORT_NOT_SAVED:
                raise ApplicationError(cause.message, type=REPORT_NOT_SAVED, non_retryable=True) from None
            error = cause.message if isinstance(cause, ApplicationError) else str(cause or exc)
            workflow.logger.error("Scan of %s failed: %s", image, error)
            return TrivyImageScanResult(image=image, status="failed", error=_shorten(error))
        return result
