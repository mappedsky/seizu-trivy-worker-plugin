"""The image scan workflows.

Deterministic orchestration only: each image is one activity on the Trivy worker's
own task queue. The scan hands its images to child workflows in batches, one batch
after another, and continues as a new run before its own history gets too long, so no
history or state grows without limit.

A tag, or the digest of a multi-platform index, does not say which image is scanned. The Trivy
worker first looks up the one platform's image that each stands for, and everything after that
goes by its digest.

How each image's scan ended is recorded in Seizu's database, and an image whose last completed
scan is recent enough is skipped, once the Trivy worker says it may still scan it. One
whose last full scan is recent enough is scanned from the SBOM it left. Records only save
work: without the database, the scan goes on and scans every image in full.

A failed image is recorded in the result and the rest continue. After every image has had a turn,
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
from datetime import datetime, timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import (
    ActivityError,
    ApplicationError,
    ChildWorkflowError,
    TimeoutType,
    is_cancelled_exception,
)
from temporalio.exceptions import TimeoutError as TemporalTimeoutError

with workflow.unsafe.imports_passed_through():
    from seizu_trivy_worker_plugin.payloads import (
        AUTHORIZE_IMAGES_ACTIVITY,
        DELETE_OLD_RECORDS_ACTIVITY,
        FIND_RECENT_SCANS_ACTIVITY,
        IMAGE_COMPLETED,
        IMAGE_FAILED,
        IMAGE_NOT_ALLOWED,
        IMAGE_REFUSED,
        IMAGE_SKIPPED,
        RECORD_ATTEMPT_ACTIVITY,
        RECORD_SCAN_ACTIVITY,
        REPORT_NOT_SAVED,
        RESOLVE_IMAGES_ACTIVITY,
        SCAN_IMAGE_ACTIVITY,
        SCAN_INCOMPLETE,
        STATUS_COMPLETED_WITH_ERRORS,
        WORKER_UNAVAILABLE,
        ScanReason,
        TrivyAuthorizeImagesInput,
        TrivyAuthorizeImagesResult,
        TrivyImageScanInput,
        TrivyImageScanResult,
        TrivyRecentScansInput,
        TrivyRecentScansResult,
        TrivyRecordAttemptInput,
        TrivyResolvedImage,
        TrivyResolveImagesInput,
        TrivyResolveImagesResult,
        TrivyScanBatchResult,
        TrivyScanInput,
        TrivyScanProgress,
        TrivyScanResult,
        known_reason,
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
# Where a result is listed: failed and refused images first, skipped ones last.
_LISTED_ORDER = {IMAGE_COMPLETED: 1, IMAGE_SKIPPED: 2}
_RECORDS_PATCH = "scan-records"
_ATTEMPTS_PATCH = "scan-attempts"
_PLATFORMS_PATCH = "scan-platforms"
# A database that is down for longer is done without, for the rest of the batch.
_RECORDS_TIMEOUT = timedelta(seconds=30)
_RECORDS_ATTEMPT_TIMEOUT = timedelta(seconds=10)
_AUTHORIZE_TIMEOUT = timedelta(minutes=1)
# For looking up a batch, and how much longer the activity gets to answer.
_RESOLVE_SECONDS = 480
_RESOLVE_MARGIN_SECONDS = 60
# What Temporal's Python worker answers for an activity it does not have.
_UNKNOWN_ACTIVITY = "NotFoundError"
# An image's name, and the platform to scan of it or "".
Target = tuple[str, str]


def _targets(images: list[str], platforms: list[str]) -> list[Target]:
    # Without platforms, a scan that started before there were any.
    return list(zip(images, platforms or [""] * len(images), strict=True))


def _split(targets: list[Target]) -> tuple[list[str], list[str]]:
    """The images, and their platforms: an empty list when none has one."""
    platforms = [platform for _, platform in targets]
    return [image for image, _ in targets], platforms if any(platforms) else []


def _shorten(error: str) -> str:
    if len(error) <= _ERROR_HEAD_CHARS + _ERROR_TAIL_CHARS:
        return error
    return f"{error[:_ERROR_HEAD_CHARS]} … {error[-_ERROR_TAIL_CHARS:]}"


def _reason(cause: BaseException | None, refused: bool) -> str:
    """The ScanReason for a scan that ended with ``cause``. Empty if a worker refused it and did not say why."""
    if isinstance(cause, TemporalTimeoutError) and cause.type == TimeoutType.START_TO_CLOSE:
        return ScanReason.TIMED_OUT
    given = known_reason(cause.details[0]) if isinstance(cause, ApplicationError) and cause.details else ""
    return given or ("" if refused else ScanReason.SCAN_FAILED)


def _incomplete(message: str) -> ApplicationError:
    return ApplicationError(message, type=SCAN_INCOMPLETE, non_retryable=True)


def completed_at(reported: str, now: datetime) -> datetime:
    """When a scan completed: what the Trivy worker says, but not after ``now``, as its clock may be ahead.

    An older worker says nothing.
    """
    try:
        return min(datetime.fromisoformat(reported), now)
    except (ValueError, TypeError):  # not a time, or one without a time zone
        return now


def _raise_if_unanswered(exc: ActivityError, scan: TrivyScanInput) -> None:
    """Fail the scan if no Trivy worker took the activity: none would take the next one."""
    if isinstance(exc.cause, TemporalTimeoutError) and exc.cause.type == TimeoutType.SCHEDULE_TO_START:
        raise ApplicationError(
            f"no Trivy worker picked up a scan from task queue '{scan.activity_task_queue}' within"
            f" {scan.queue_wait_seconds}s. Check that the worker is running, and that its TRIVY_TASK_QUEUE"
            " and TEMPORAL_NAMESPACE are Seizu's. If workers are only busy, raise TRIVY_QUEUE_WAIT_SECONDS",
            type=WORKER_UNAVAILABLE,
            non_retryable=True,
        ) from None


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
    total.images_skipped += statuses[IMAGE_SKIPPED]
    total.images_from_sbom += sum(result.from_sbom for result in results)
    vulnerabilities = Counter(total.vulnerabilities)
    for result in results:
        vulnerabilities.update(result.vulnerabilities)
    total.vulnerabilities = dict(sorted(vulnerabilities.items()))
    listed = sorted([*total.images, *results], key=lambda result: _LISTED_ORDER.get(result.status, 0))
    total.images = _fitting(listed, MAX_LISTED_BYTES)


def next_input(scan: TrivyScanInput, pending: list[Target], progress: TrivyScanProgress) -> TrivyScanInput:
    """The input of the scan's next run, small enough for one payload."""
    names, platforms = _split(pending)
    size = len(json.dumps([*names, *platforms, *progress.failed, *progress.failed_platforms]))
    images = _fitting(progress.result.images, max(0, _MAX_CARRIED_BYTES - size))
    return replace(
        scan,
        images=names,
        platforms=platforms,
        progress=replace(progress, result=replace(progress.result, images=images)),
    )


@workflow.defn(name="trivy_image_scan")
class TrivyImageScanWorkflow:
    @workflow.run
    async def run(self, scan: TrivyScanInput) -> TrivyScanResult:
        # Each platform of an image once.
        pending = list(dict.fromkeys(_targets(scan.images, scan.platforms)))
        progress = scan.progress or TrivyScanProgress(images_requested=len(pending))
        failed = _targets(progress.failed, progress.failed_platforms)
        while True:
            while pending:
                batch, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
                progress.batches += 1
                results = await self._scan_batch(scan, batch, progress.batches)
                if progress.attempt < scan.retry_attempts:
                    failed += [
                        target for target, result in zip(batch, results, strict=True) if result.status == IMAGE_FAILED
                    ]
                    progress.failed, progress.failed_platforms = _split(failed)
                    results = [result for result in results if result.status != IMAGE_FAILED]
                add_results(progress.result, results)
                # Between batches, when none is running.
                if (pending or failed) and workflow.info().is_continue_as_new_suggested():
                    workflow.continue_as_new(next_input(scan, pending, progress))
            if not failed:
                break
            wait = min(scan.retry_wait_seconds * 4 ** (progress.attempt - 1), _MAX_RETRY_WAIT_SECONDS)
            workflow.logger.info("Trying %d failed images again in %ds", len(failed), wait)
            await workflow.sleep(wait)
            progress.attempt += 1
            pending, failed = failed, []
            progress.failed, progress.failed_platforms = [], []

        result = progress.result
        if result.images_total != progress.images_requested:
            raise _incomplete(
                f"{progress.images_requested} images were to be scanned, and {result.images_total} have a result"
            )
        if result.images_failed or result.images_refused:
            result.status = STATUS_COMPLETED_WITH_ERRORS
        result.images_omitted = result.images_total - len(result.images)
        if workflow.patched(_RECORDS_PATCH):
            await self._delete_old_records()
        workflow.logger.info(
            "Scanned %d images: %d completed, %d skipped, %d failed, %d refused",
            result.images_total,
            result.images_completed,
            result.images_skipped,
            result.images_failed,
            result.images_refused,
        )
        return result

    @staticmethod
    async def _delete_old_records() -> None:
        try:
            await workflow.execute_activity(
                DELETE_OLD_RECORDS_ACTIVITY,
                start_to_close_timeout=_RECORDS_ATTEMPT_TIMEOUT,
                schedule_to_close_timeout=_RECORDS_TIMEOUT,
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
        except ActivityError as exc:
            if is_cancelled_exception(exc):
                raise
            workflow.logger.error("Could not delete old scan records, so the next scan does: %s", exc.cause)

    @staticmethod
    async def _scan_batch(scan: TrivyScanInput, targets: list[Target], number: int) -> list[TrivyImageScanResult]:
        images, platforms = _split(targets)
        try:
            batch: TrivyScanBatchResult = await workflow.execute_child_workflow(
                TrivyImageScanBatchWorkflow.run,
                replace(scan, images=images, platforms=platforms, progress=None),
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
    """Scans each image once, except those scanned recently."""

    def __init__(self) -> None:
        # False from the first time the database fails.
        self._keeps_records = False
        self._keeps_attempts = False

    @workflow.run
    async def run(self, scan: TrivyScanInput) -> TrivyScanBatchResult:
        # False only for a batch that started before scans were recorded.
        self._keeps_records = workflow.patched(_RECORDS_PATCH)
        # False only for a batch that started when only completed scans were.
        self._keeps_attempts = workflow.patched(_ATTEMPTS_PATCH)
        recent = await self._recent_scans(scan, scan.images)
        skipped = {result.image: result for result in await self._authorized(scan, recent.skipped)}
        platforms = scan.platforms or [""] * len(scan.images)
        for result in skipped.values():
            if result.status == IMAGE_NOT_ALLOWED:
                await self._record(result, platforms[scan.images.index(result.image)])
        use_sbom = set(recent.use_sbom)
        results = {index: skipped[image] for index, image in enumerate(scan.images) if image in skipped}
        # What to scan for each of the others.
        found = {
            index: TrivyResolvedImage(image=image) for index, image in enumerate(scan.images) if index not in results
        }
        if workflow.patched(_PLATFORMS_PATCH):
            # An image with a record was scanned, so its digest is already one platform's.
            unknown = [index for index, target in found.items() if target.image not in use_sbom]
            answers = await self._resolved(scan, unknown)
            found |= {index: target for index, (target, _) in answers.items()}
            # Again, for the digests that were not known before.
            looked_up = set(scan.images)
            names = [found[index].image for index in unknown if found[index].image not in {"", *looked_up}]
            recent = await self._recent_scans(scan, list(dict.fromkeys(names)))
            use_sbom.update(recent.use_sbom)
            # With those skipped above, which a tag can stand for too. The worker has allowed them all.
            skipped = {image: result for image, result in skipped.items() if result.status == IMAGE_SKIPPED}
            skipped |= {result.image: result for result in recent.skipped}
            for index in unknown:
                target = found[index]
                if target.image in skipped:
                    results[index] = self._named(skipped[target.image], scan.images[index], target)
                elif not target.image:
                    status = IMAGE_NOT_ALLOWED if target.refused else IMAGE_FAILED
                    result = TrivyImageScanResult(
                        image="", status=status, error=_shorten(target.error), reason=known_reason(target.reason)
                    )
                    target = replace(target, platform=target.platform or platforms[index])
                    results[index] = result = self._named(result, scan.images[index], target)
                    await self._record(result, platforms[index], answers[index][1])
        # Shared by the tasks below: each takes the next image when it is free.
        remaining = iter([(index, target) for index, target in found.items() if index not in results])

        async def scan_remaining() -> None:
            for index, target in remaining:
                result = await self._scan_image(scan, target.image, target.image in use_sbom)
                results[index] = result = self._named(result, scan.images[index], target)
                await self._record(result, platforms[index])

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
    def _named(result: TrivyImageScanResult, image: str, found: TrivyResolvedImage) -> TrivyImageScanResult:
        """The result under the name that was asked for. A failure has the digest too, if it is known."""
        return replace(result, image=image, digest=result.digest or found.digest, platform=found.platform)

    async def _resolved(
        self, scan: TrivyScanInput, indexes: list[int]
    ) -> dict[int, tuple[TrivyResolvedImage, datetime]]:
        """The image to scan for each of these, or why there is none, and when the worker said so.

        Slow ones use up only their own turn: those the worker did not get to are asked for again.
        """
        found: dict[int, tuple[TrivyResolvedImage, datetime]] = {}
        while indexes:
            answers = await self._look_up(scan, indexes)
            now = workflow.now()
            found |= {index: (answer, now) for index, answer in answers.items()}
            left = [index for index in indexes if answers[index].not_reached]
            if len(left) == len(indexes):
                break
            indexes = left
        return found

    async def _look_up(self, scan: TrivyScanInput, indexes: list[int]) -> dict[int, TrivyResolvedImage]:
        """The worker's answer for each of these, as many as it gets to in one activity."""
        platforms = scan.platforms or [""] * len(scan.images)
        images = [scan.images[index] for index in indexes]
        try:
            answer: TrivyResolveImagesResult = await workflow.execute_activity(
                RESOLVE_IMAGES_ACTIVITY,  # by name: registered on the Trivy worker
                TrivyResolveImagesInput(
                    images=images, platforms=[platforms[index] for index in indexes], timeout_seconds=_RESOLVE_SECONDS
                ),
                result_type=TrivyResolveImagesResult,
                task_queue=scan.activity_task_queue,
                schedule_to_start_timeout=timedelta(seconds=scan.queue_wait_seconds),
                start_to_close_timeout=timedelta(seconds=_RESOLVE_SECONDS + _RESOLVE_MARGIN_SECONDS),
                heartbeat_timeout=timedelta(seconds=scan.heartbeat_timeout_seconds),
                # The scan tries failed images again itself, after the others.
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
        except ActivityError as exc:
            if is_cancelled_exception(exc):
                raise
            _raise_if_unanswered(exc, scan)
            if isinstance(exc.cause, ApplicationError) and exc.cause.type == _UNKNOWN_ACTIVITY:
                workflow.logger.warning("The Trivy worker is too old to look up platforms: %s", exc.cause)
                return {index: TrivyResolvedImage(image=image) for index, image in zip(indexes, images, strict=True)}
            workflow.logger.error("Looking up %d images failed: %s", len(images), exc.cause)
            return {
                index: TrivyResolvedImage(
                    error=f"the Trivy worker could not look up the image: {exc.cause}", reason=ScanReason.LOOKUP_FAILED
                )
                for index in indexes
            }
        if len(answer.images) != len(indexes):
            raise _incomplete(f"{len(indexes)} images were to be looked up, and {len(answer.images)} have an answer")
        return dict(zip(indexes, answer.images, strict=True))

    async def _recent_scans(self, scan: TrivyScanInput, images: list[str]) -> TrivyRecentScansResult:
        if not (images and self._keeps_records and (scan.rescan_after_seconds or scan.full_scan_after_seconds)):
            return TrivyRecentScansResult()
        try:
            found: TrivyRecentScansResult = await workflow.execute_activity(
                FIND_RECENT_SCANS_ACTIVITY,  # by name: its module imports Seizu
                TrivyRecentScansInput(
                    images=images,
                    max_age_seconds=scan.rescan_after_seconds,
                    max_sbom_age_seconds=scan.full_scan_after_seconds,
                ),
                result_type=TrivyRecentScansResult,
                start_to_close_timeout=_RECORDS_ATTEMPT_TIMEOUT,
                schedule_to_close_timeout=_RECORDS_TIMEOUT,
            )
        except ActivityError as exc:
            if is_cancelled_exception(exc):
                raise
            self._keeps_records = False
            workflow.logger.error(
                "Could not look up recent scans, so this batch is scanned in full and not recorded: %s", exc.cause
            )
            return TrivyRecentScansResult()
        return found

    @staticmethod
    async def _authorized(scan: TrivyScanInput, skipped: list[TrivyImageScanResult]) -> list[TrivyImageScanResult]:
        """The results of ``skipped`` that may be used, with a refusal for each image the worker would refuse.

        An image the worker says nothing about is left out, and so is scanned.
        """
        if not skipped:
            return []
        try:
            answer: TrivyAuthorizeImagesResult = await workflow.execute_activity(
                AUTHORIZE_IMAGES_ACTIVITY,  # by name: registered on the Trivy worker
                TrivyAuthorizeImagesInput(images=[result.image for result in skipped]),
                result_type=TrivyAuthorizeImagesResult,
                task_queue=scan.activity_task_queue,
                schedule_to_start_timeout=timedelta(seconds=scan.queue_wait_seconds),
                start_to_close_timeout=_AUTHORIZE_TIMEOUT,
                # A worker older than this activity fails it every time.
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
        except ActivityError as exc:
            if is_cancelled_exception(exc):
                raise
            _raise_if_unanswered(exc, scan)
            workflow.logger.warning("The Trivy worker did not check recent images, so they are scanned: %s", exc.cause)
            return []
        allowed = set(answer.allowed)
        return [result for result in skipped if result.image in allowed] + [
            TrivyImageScanResult(
                image=image,
                status=IMAGE_NOT_ALLOWED,
                error=_shorten(error),
                reason=known_reason(answer.reasons.get(image)),
            )
            for image, error in answer.refused.items()
        ]

    async def _record(
        self, result: TrivyImageScanResult, requested_platform: str, attempted_at: datetime | None = None
    ) -> None:
        """Record how an attempt ended, at ``attempted_at`` if that was not just now."""
        completed = result.status == IMAGE_COMPLETED
        if not self._keeps_records or not (completed or self._keeps_attempts):
            return
        # The times are set here, once, so that trying to record it again does not make it look newer.
        now = attempted_at or workflow.now()
        if completed:
            result = replace(result, scanned_at=completed_at(result.scanned_at, now).isoformat())
        attempt = TrivyRecordAttemptInput(result, now.isoformat(), requested_platform)
        try:
            await workflow.execute_activity(
                RECORD_ATTEMPT_ACTIVITY if self._keeps_attempts else RECORD_SCAN_ACTIVITY,
                attempt if self._keeps_attempts else result,
                start_to_close_timeout=_RECORDS_ATTEMPT_TIMEOUT,
                schedule_to_close_timeout=_RECORDS_TIMEOUT,
            )
        except ActivityError as exc:
            if is_cancelled_exception(exc):
                raise
            self._keeps_records = False
            workflow.logger.error(
                "Could not record the scan of %s. The rest of this batch is not recorded either: %s",
                result.image,
                exc.cause,
            )

    @staticmethod
    async def _scan_image(scan: TrivyScanInput, image: str, use_sbom: bool) -> TrivyImageScanResult:
        try:
            result: TrivyImageScanResult = await workflow.execute_activity(
                SCAN_IMAGE_ACTIVITY,  # by name: registered on the Trivy worker
                TrivyImageScanInput(image=image, timeout_seconds=scan.scan_timeout_seconds, use_sbom=use_sbom),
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
            _raise_if_unanswered(exc, scan)
            cause = exc.cause
            if isinstance(cause, ApplicationError) and cause.type == REPORT_NOT_SAVED:
                raise ApplicationError(cause.message, type=REPORT_NOT_SAVED, non_retryable=True) from None
            error = cause.message if isinstance(cause, ApplicationError) else str(cause or exc)
            workflow.logger.error("Scan of %s failed: %s", image, error)
            refused = isinstance(cause, ApplicationError) and cause.type == IMAGE_REFUSED
            return TrivyImageScanResult(
                image=image,
                status=IMAGE_NOT_ALLOWED if refused else IMAGE_FAILED,
                error=_shorten(error),
                reason=_reason(cause, refused),
            )
        return replace(result, image=image)


# Every workflow class a worker has to register to run a scan.
WORKFLOWS: list[type] = [TrivyImageScanWorkflow, TrivyImageScanBatchWorkflow]
