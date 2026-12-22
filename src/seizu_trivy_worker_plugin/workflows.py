"""The image scan workflows.

Deterministic orchestration only: each image is one activity on the Trivy worker's
own task queue. The scan hands its images to child workflows in batches, one batch
after another, and continues as a new run before its own history gets too long, so no
history or state grows without limit.

A failed image is recorded and the rest continue. After every image has had a turn,
the failed ones are tried again in another pass. When no worker answers, or reports
cannot be saved, every other image would fail the same way, so the scan itself fails
there with that error.

The workflow types and activity name are durable: running scans and stored workflows
refer to them.
"""

import asyncio
import json
from collections import Counter
from dataclasses import asdict, replace
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError, ChildWorkflowError, TimeoutType
from temporalio.exceptions import TimeoutError as TemporalTimeoutError

with workflow.unsafe.imports_passed_through():
    from seizu_trivy_worker_plugin.payloads import (
        IMAGE_COMPLETED,
        IMAGE_FAILED,
        IMAGE_NOT_ALLOWED,
        IMAGE_REFUSED,
        REPORT_NOT_SAVED,
        SCAN_IMAGE_ACTIVITY,
        SCAN_INCOMPLETE,
        STATUS_COMPLETED_WITH_ERRORS,
        WORKER_UNAVAILABLE,
        TrivyImageScanInput,
        TrivyImageScanResult,
        TrivyScanBatchResult,
        TrivyScanInput,
        TrivyScanProgress,
        TrivyScanResult,
    )

# Images in one batch, which bounds a batch's history and result.
BATCH_SIZE = 200
# What the images listed in a scan's result may take, as JSON: below the 1 MB Seizu
# accepts by default, and the 2 MB Temporal does.
MAX_LISTED_BYTES = 750_000
# What a scan may carry to its next run, as JSON: below Temporal's 2 MB.
_MAX_CARRIED_BYTES = 1_900_000
_MAX_RETRY_WAIT_SECONDS = 600
# Above the worker's own limit for Trivy, for stopping it and saving the report.
_TIMEOUT_MARGIN_SECONDS = 120
# Trivy's error starts with what failed and ends with the registry's reason.
_ERROR_HEAD_CHARS = 150
_ERROR_TAIL_CHARS = 350


def _shorten(error: str) -> str:
    if len(error) <= _ERROR_HEAD_CHARS + _ERROR_TAIL_CHARS:
        return error
    return f"{error[:_ERROR_HEAD_CHARS]} … {error[-_ERROR_TAIL_CHARS:]}"


def _incomplete(message: str) -> ApplicationError:
    return ApplicationError(message, type=SCAN_INCOMPLETE, non_retryable=True)


def _fitting(images: list[TrivyImageScanResult], max_bytes: int) -> list[TrivyImageScanResult]:
    """The first of ``images`` that together take up to ``max_bytes`` as JSON."""
    size = 0
    for count, image in enumerate(images):
        size += len(json.dumps(asdict(image))) + 2
        if size > max_bytes:
            return images[:count]
    return images


def add_results(total: TrivyScanResult, results: list[TrivyImageScanResult]) -> None:
    """Count images that are done, and list as many of them all as fit."""
    statuses = Counter(result.status for result in results)
    total.images_total += len(results)
    total.images_completed += statuses[IMAGE_COMPLETED]
    total.images_failed += statuses[IMAGE_FAILED]
    total.images_refused += statuses[IMAGE_NOT_ALLOWED]
    vulnerabilities = Counter(total.vulnerabilities)
    for result in results:
        vulnerabilities.update(result.vulnerabilities)
    total.vulnerabilities = dict(sorted(vulnerabilities.items()))
    listed = sorted([*total.images, *results], key=lambda result: result.status == IMAGE_COMPLETED)
    total.images = _fitting(listed, MAX_LISTED_BYTES)


def next_input(scan: TrivyScanInput, pending: list[str], progress: TrivyScanProgress) -> TrivyScanInput:
    """The input of the scan's next run, small enough for one payload."""
    names = len(json.dumps([*pending, *progress.failed]))
    images = _fitting(progress.result.images, max(0, _MAX_CARRIED_BYTES - names))
    return replace(scan, images=pending, progress=replace(progress, result=replace(progress.result, images=images)))


@workflow.defn(name="trivy_image_scan")
class TrivyImageScanWorkflow:
    @workflow.run
    async def run(self, scan: TrivyScanInput) -> TrivyScanResult:
        # Each image once.
        pending = list(dict.fromkeys(scan.images))
        progress = scan.progress or TrivyScanProgress(images_requested=len(pending))
        while True:
            while pending:
                batch, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
                progress.batches += 1
                results = await self._scan_batch(scan, batch, progress.batches)
                if progress.attempt < scan.retry_attempts:
                    progress.failed += [result.image for result in results if result.status == IMAGE_FAILED]
                    results = [result for result in results if result.status != IMAGE_FAILED]
                add_results(progress.result, results)
                # Between batches, when none is running.
                if (pending or progress.failed) and workflow.info().is_continue_as_new_suggested():
                    workflow.continue_as_new(next_input(scan, pending, progress))
            if not progress.failed:
                break
            wait = min(scan.retry_wait_seconds * 4 ** (progress.attempt - 1), _MAX_RETRY_WAIT_SECONDS)
            workflow.logger.info("Trying %d failed images again in %ds", len(progress.failed), wait)
            await workflow.sleep(wait)
            progress.attempt += 1
            pending, progress.failed = progress.failed, []

        result = progress.result
        if result.images_total != progress.images_requested:
            raise _incomplete(
                f"{progress.images_requested} images were to be scanned, and {result.images_total} have a result"
            )
        if result.images_completed != result.images_total:
            result.status = STATUS_COMPLETED_WITH_ERRORS
        result.images_omitted = result.images_total - len(result.images)
        workflow.logger.info(
            "Scanned %d images: %d completed, %d failed, %d refused",
            result.images_total,
            result.images_completed,
            result.images_failed,
            result.images_refused,
        )
        return result

    @staticmethod
    async def _scan_batch(scan: TrivyScanInput, images: list[str], number: int) -> list[TrivyImageScanResult]:
        try:
            batch: TrivyScanBatchResult = await workflow.execute_child_workflow(
                TrivyImageScanBatchWorkflow.run,
                replace(scan, images=images, progress=None),
                id=f"{workflow.info().workflow_id}:batch-{number}",
            )
        except ChildWorkflowError as exc:
            # Fail with the batch's own reason, not "child workflow failed".
            if isinstance(exc.cause, ApplicationError):
                raise ApplicationError(exc.cause.message, type=exc.cause.type, non_retryable=True) from None
            raise
        if [result.image for result in batch.images] != images:
            raise _incomplete(f"Batch {number} does not have one result for each of its {len(images)} images")
        return batch.images


@workflow.defn(name="trivy_image_scan_batch")
class TrivyImageScanBatchWorkflow:
    """Scans each image once."""

    @workflow.run
    async def run(self, scan: TrivyScanInput) -> TrivyScanBatchResult:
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

        if len(results) != len(scan.images):
            raise _incomplete(f"{len(scan.images)} images were to be scanned, and {len(results)} have a result")
        return TrivyScanBatchResult(images=[results[index] for index in range(len(scan.images))])

    @staticmethod
    async def _scan_image(scan: TrivyScanInput, image: str) -> TrivyImageScanResult:
        try:
            result: TrivyImageScanResult = await workflow.execute_activity(
                SCAN_IMAGE_ACTIVITY,  # by name: registered on the Trivy worker
                TrivyImageScanInput(image=image, timeout_seconds=scan.scan_timeout_seconds),
                result_type=TrivyImageScanResult,
                task_queue=scan.activity_task_queue,
                # Bounds the wait for a free worker.
                schedule_to_start_timeout=timedelta(seconds=scan.queue_wait_seconds),
                start_to_close_timeout=timedelta(seconds=scan.scan_timeout_seconds + _TIMEOUT_MARGIN_SECONDS),
                heartbeat_timeout=timedelta(seconds=scan.heartbeat_timeout_seconds),
                # The scan tries failed images again itself, after the others.
                retry_policy=RetryPolicy(maximum_attempts=1),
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
            refused = isinstance(cause, ApplicationError) and cause.type == IMAGE_REFUSED
            return TrivyImageScanResult(
                image=image, status=IMAGE_NOT_ALLOWED if refused else IMAGE_FAILED, error=_shorten(error)
            )
        return replace(result, image=image)


# Every workflow class a worker has to register to run a scan.
WORKFLOWS: list[type] = [TrivyImageScanWorkflow, TrivyImageScanBatchWorkflow]
