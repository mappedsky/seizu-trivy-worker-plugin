import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from temporalio import activity
from temporalio.client import WorkflowExecutionStatus, WorkflowFailureError
from temporalio.exceptions import ApplicationError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import UnsandboxedWorkflowRunner, Worker, WorkflowRunner
from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner

from seizu_trivy_worker_plugin import workflows
from seizu_trivy_worker_plugin.payloads import (
    AUTHORIZE_IMAGES_ACTIVITY,
    DELETE_OLD_RECORDS_ACTIVITY,
    FIND_RECENT_SCANS_ACTIVITY,
    IMAGE_REFUSED,
    RECORD_ATTEMPT_ACTIVITY,
    RECORD_SCAN_ACTIVITY,
    REPORT_NOT_SAVED,
    RESOLVE_IMAGES_ACTIVITY,
    SCAN_FAILED,
    SCAN_IMAGE_ACTIVITY,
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
    TrivyScanInput,
    TrivyScanProgress,
    TrivyScanResult,
)
from seizu_trivy_worker_plugin.workflows import WORKFLOWS, TrivyImageScanWorkflow, add_results, completed_at, next_input


@pytest.fixture
async def env() -> AsyncIterator[WorkflowEnvironment]:
    async with await WorkflowEnvironment.start_local() as environment:
        yield environment


class Records:
    """The record activities, over a dict instead of a database."""

    def __init__(self, *recent: str, use_sbom: tuple[str, ...] = (), down: bool = False, failures: int = 0) -> None:
        self.recent = recent
        self.platforms: list[tuple[str, str, str]] = []
        self.use_sbom = use_sbom
        self.down = down
        self.lookups: list[TrivyRecentScansInput] = []
        self.recorded: list[str] = []
        self.results: list[TrivyImageScanResult] = []
        self.statuses: list[tuple[str, str]] = []
        self.attempted_at: list[str] = []
        self.attempts = 0
        self.failures = failures
        self.times: list[str] = []
        self.deletions = 0

    def activities(self) -> list[Callable[..., Any]]:
        @activity.defn(name=FIND_RECENT_SCANS_ACTIVITY)
        async def find(request: TrivyRecentScansInput) -> TrivyRecentScansResult:
            self.lookups.append(request)
            if self.down:
                raise ApplicationError("no database", non_retryable=True)
            return TrivyRecentScansResult(
                skipped=[
                    TrivyImageScanResult(image=image, status="skipped", vulnerabilities={"HIGH": 1})
                    for image in request.images
                    if image in self.recent
                ],
                use_sbom=[image for image in request.images if image in self.use_sbom],
            )

        @activity.defn(name=RECORD_SCAN_ACTIVITY)
        async def record_scan(result: TrivyImageScanResult) -> None:
            raise ApplicationError("only for workflows that started earlier", non_retryable=True)

        @activity.defn(name=RECORD_ATTEMPT_ACTIVITY)
        async def record(attempt: TrivyRecordAttemptInput) -> None:
            result = attempt.result
            self.attempts += 1
            self.attempted_at.append(attempt.attempted_at)
            self.times.append(result.scanned_at)
            if self.down or self.attempts <= self.failures:
                raise ConnectionError("no database")
            self.statuses.append((result.image, result.status))
            self.platforms.append((result.image, attempt.requested_platform, result.status))
            if result.status == "completed":
                self.recorded.append(result.image)
                self.results.append(result)

        @activity.defn(name=DELETE_OLD_RECORDS_ACTIVITY)
        async def delete() -> None:
            self.deletions += 1
            if self.down:
                raise ConnectionError("no database")

        return [find, record_scan, record, delete]


@activity.defn(name=AUTHORIZE_IMAGES_ACTIVITY)
async def _authorize(request: TrivyAuthorizeImagesInput) -> TrivyAuthorizeImagesResult:
    """Refuses images named "banned…"."""
    banned = [image for image in request.images if image.startswith("banned")]
    return TrivyAuthorizeImagesResult(
        allowed=[image for image in request.images if image not in banned],
        refused=dict.fromkeys(banned, "not in an allowed registry"),
        reasons=dict.fromkeys(banned, ScanReason.REGISTRY_NOT_ALLOWED),
    )


@activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
async def _resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
    """Every name stands for one image."""
    return TrivyResolveImagesResult([TrivyResolvedImage(image=image) for image in request.images])


async def _scan(
    env: WorkflowEnvironment,
    images: list[str],
    scanner: Callable[..., Any] | None,
    records: Records | None = None,
    authorize: Callable[..., Any] | None = _authorize,
    resolve: Callable[..., Any] | None = _resolve,
    runner: WorkflowRunner | None = None,
    **options: Any,
) -> TrivyScanResult:
    queue = f"seizu-{uuid.uuid4()}"
    scan_queue = f"trivy-{uuid.uuid4()}"
    workflow_input = TrivyScanInput(
        scheduled_query_id="sq-1",
        images=images,
        activity_task_queue=scan_queue,
        **{"queue_wait_seconds": 30, "retry_wait_seconds": 0, **options},
    )

    async def run() -> TrivyScanResult:
        activities = (records or Records()).activities()
        async with Worker(
            env.client,
            task_queue=queue,
            workflows=WORKFLOWS,
            activities=activities,
            workflow_runner=runner or SandboxedWorkflowRunner(),
        ):
            return await env.client.execute_workflow(
                TrivyImageScanWorkflow.run, workflow_input, id=str(uuid.uuid4()), task_queue=queue
            )

    scan_activities = [found for found in (scanner, authorize, resolve) if found is not None]
    if scanner is None:
        return await run()
    async with Worker(env.client, task_queue=scan_queue, activities=scan_activities):
        return await run()


async def test_a_failed_image_does_not_stop_the_others(env: WorkflowEnvironment) -> None:
    attempts: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        attempts.append(scan.image)
        if scan.image == "refused":
            raise ApplicationError("not allowed", type=IMAGE_REFUSED)
        if scan.image == "broken":
            raise ApplicationError("what failed" + "x" * 5000 + "the reason", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed", vulnerabilities={"HIGH": 2})

    result = await _scan(env, ["good", "refused", "broken"], scanner, retry_attempts=2)
    assert result.status == "completed_with_errors"
    assert [(image.image, image.status) for image in result.images] == [
        ("refused", "refused"),
        ("broken", "failed"),
        ("good", "completed"),
    ]
    assert result.images[0].error == "not allowed"
    long_error = result.images[1].error
    assert len(long_error) < 510
    assert long_error.startswith("what failed") and long_error.endswith("the reason")
    assert result.images[2].vulnerabilities == {"HIGH": 2}
    assert (result.images_total, result.images_completed, result.images_failed, result.images_refused) == (3, 1, 1, 1)
    assert result.images_omitted == 0
    # Only the failure that could be temporary is tried again, after the others.
    assert attempts == ["good", "refused", "broken", "broken"]


async def test_an_image_that_works_on_a_later_attempt_is_completed(env: WorkflowEnvironment) -> None:
    attempts: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        attempts.append(scan.image)
        if scan.image == "limited" and attempts.count("limited") < 3:
            raise ApplicationError("429 Too Many Requests", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed", vulnerabilities={"LOW": 1})

    result = await _scan(env, ["limited", "good"], scanner)
    assert attempts == ["limited", "good", "limited", "limited"]
    assert (result.status, result.images_completed, result.vulnerabilities) == ("completed", 2, {"LOW": 2})


async def test_every_image_of_every_batch_is_scanned(env: WorkflowEnvironment) -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        if scan.image == "7" and scanned.count("7") == 1:
            raise ApplicationError("once", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed")

    # Three batches, the last one short.
    images = [str(number) for number in range(workflows.BATCH_SIZE * 2 + 50)]
    result = await _scan(env, images, scanner, parallel_scans=20)
    assert sorted(scanned) == sorted([*images, "7"])
    assert (result.status, result.images_total, result.images_completed) == ("completed", len(images), len(images))
    assert {image.image for image in result.images} == set(images)


def test_a_result_too_large_for_a_payload_keeps_failures_and_totals() -> None:
    name = "registry.example.com/" + "a" * 150
    results = [
        TrivyImageScanResult(image=f"{name}:{number}", status="completed", vulnerabilities={"HIGH": 1})
        for number in range(10_000)
    ]
    results.append(TrivyImageScanResult(image="last", status="failed", error="…" * 500))
    summary = TrivyScanResult()
    for start in range(0, len(results), 1000):
        add_results(summary, results[start : start + 1000])
    assert summary.images[0].image == "last"
    assert (summary.images_total, summary.images_completed, summary.images_failed) == (10_001, 10_000, 1)
    assert summary.vulnerabilities == {"HIGH": 10_000}
    assert 700_000 < len(json.dumps(asdict(summary))) < 800_000


def test_what_a_scan_carries_to_its_next_run_fits_in_a_payload() -> None:
    names = [f"registry.example.com/{number}/" + "a" * 100 for number in range(12_000)]
    progress = TrivyScanProgress(images_requested=20_000, failed=names[:1000])
    add_results(progress.result, [TrivyImageScanResult(image=name, status="completed") for name in names[:8000]])
    scan = TrivyScanInput(scheduled_query_id="sq-1", images=names)
    carried = next_input(scan, [(name, "") for name in names[1000:]], progress)
    assert 1_800_000 < len(json.dumps(asdict(carried))) < 2_000_000
    assert (carried.images, carried.platforms) == (names[1000:], [])
    assert carried.progress is not None and carried.progress.result.images
    # Only the list is cut. What is left to do, and the totals, are not.
    assert replace(carried.progress, result=progress.result) == progress
    assert carried.progress.result.images_completed == 8000


async def test_a_scan_with_a_long_history_continues_as_a_new_run() -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        if scan.image == "gone" or scanned.count("7") == 1 and scan.image == "7":
            raise ApplicationError("failed", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed", vulnerabilities={"LOW": 1})

    images = ["gone", *(str(number) for number in range(workflows.BATCH_SIZE * 2))]
    # Some without one.
    platforms = {image: f"linux/{image}" if index % 3 else "" for index, image in enumerate(images)}
    records = Records()
    # A server that suggests it after every batch.
    async with await WorkflowEnvironment.start_local(
        dev_server_extra_args=["--dynamic-config-value", "limit.historyCount.suggestContinueAsNew=5"]
    ) as env:
        scan = TrivyScanInput(
            scheduled_query_id="sq-1",
            images=images,
            platforms=list(platforms.values()),
            activity_task_queue="trivy",
            retry_attempts=2,
            retry_wait_seconds=0,
            parallel_scans=20,
        )
        async with (
            Worker(env.client, task_queue="seizu", workflows=WORKFLOWS, activities=records.activities()),
            Worker(env.client, task_queue="trivy", activities=[scanner, _resolve]),
        ):
            handle = await env.client.start_workflow(TrivyImageScanWorkflow.run, scan, id="long", task_queue="seizu")
            result = await handle.result()
        first = env.client.get_workflow_handle("long", run_id=handle.first_execution_run_id)
        assert (await first.describe()).status == WorkflowExecutionStatus.CONTINUED_AS_NEW
    assert sorted(scanned) == sorted([*images, "7", "gone"])
    assert {(image, platform) for image, platform, _ in records.platforms} == set(platforms.items())
    assert (result.status, result.images_total, result.images_completed, result.images_failed) == (
        "completed_with_errors",
        len(images),
        len(images) - 1,
        1,
    )
    assert result.images[0].image == "gone"
    assert (len(result.images), result.vulnerabilities) == (len(images), {"LOW": len(images) - 1})


async def test_parallel_scans_are_limited_and_results_keep_their_order(env: WorkflowEnvironment) -> None:
    running = 0
    most = 0

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.3 if scan.image == "0" else 0.1)
        running -= 1
        return TrivyImageScanResult(image=scan.image, status="completed")

    images = [str(number) for number in range(6)]
    result = await _scan(env, images, scanner, parallel_scans=2)
    assert result.status == "completed"
    assert [image.image for image in result.images] == images
    assert most == 2


async def test_a_report_that_cannot_be_saved_fails_the_scan(env: WorkflowEnvironment) -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        raise ApplicationError("no access to the bucket", type=REPORT_NOT_SAVED)

    with pytest.raises(WorkflowFailureError) as excinfo:
        await _scan(env, ["one", "two"], scanner)
    cause = excinfo.value.cause
    assert isinstance(cause, ApplicationError)
    assert (cause.type, cause.message) == (REPORT_NOT_SAVED, "no access to the bucket")
    assert set(scanned) == {"one"}


async def test_a_missing_worker_fails_the_scan_and_says_what_to_check(env: WorkflowEnvironment) -> None:
    with pytest.raises(WorkflowFailureError) as excinfo:
        await _scan(env, ["one", "two"], None, queue_wait_seconds=1)
    cause = excinfo.value.cause
    assert isinstance(cause, ApplicationError)
    assert cause.type == WORKER_UNAVAILABLE
    assert "TRIVY_TASK_QUEUE" in cause.message


async def test_recent_images_are_skipped_and_every_other_outcome_is_recorded(env: WorkflowEnvironment) -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        if scan.image == "refused":
            raise ApplicationError("not allowed", type=IMAGE_REFUSED)
        if scan.image == "broken":
            raise ApplicationError("broken", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed", vulnerabilities={"HIGH": 2})

    records = Records("recent")
    images = ["recent", "due", "refused", "broken"]
    result = await _scan(env, images, scanner, records, rescan_after_seconds=60, retry_attempts=1)
    assert scanned == ["due", "refused", "broken"]
    assert records.statuses == [("due", "completed"), ("refused", "refused"), ("broken", "failed")]
    assert records.lookups == [TrivyRecentScansInput(images=images, max_age_seconds=60)]
    assert [(image.image, image.status) for image in result.images] == [
        ("refused", "refused"),
        ("broken", "failed"),
        ("due", "completed"),
        ("recent", "skipped"),
    ]
    assert (result.images_total, result.images_completed, result.images_skipped) == (4, 1, 1)
    # A skipped image still counts with what its last scan found.
    assert result.vulnerabilities == {"HIGH": 3}


@activity.defn(name=SCAN_IMAGE_ACTIVITY)
async def _complete(scan: TrivyImageScanInput) -> TrivyImageScanResult:
    return TrivyImageScanResult(image=scan.image, status="completed")


async def test_a_recent_scan_shows_nothing_of_an_image_the_worker_would_refuse(env: WorkflowEnvironment) -> None:
    records = Records("a", "banned")
    result = await _scan(env, ["a", "banned"], _complete, records, rescan_after_seconds=60)
    assert records.statuses == [("banned", "refused")]
    assert [(image.image, image.status, image.vulnerabilities, image.report) for image in result.images] == [
        ("banned", "refused", {}, ""),
        ("a", "skipped", {"HIGH": 1}, ""),
    ]
    assert (result.images[0].error, result.images[0].reason) == ("not in an allowed registry", "registry_not_allowed")
    assert (result.status, result.images_refused, result.images_completed) == ("completed_with_errors", 1, 0)


async def test_a_worker_that_cannot_authorize_images_scans_them(env: WorkflowEnvironment) -> None:
    records = Records("a", "b")
    result = await _scan(env, ["a", "b"], _complete, records, authorize=None, rescan_after_seconds=60)
    assert (result.images_completed, result.images_skipped) == (2, 0)


async def test_recent_scans_are_not_used_without_a_worker(env: WorkflowEnvironment) -> None:
    with pytest.raises(WorkflowFailureError) as excinfo:
        await _scan(env, ["a"], None, Records("a"), rescan_after_seconds=60, queue_wait_seconds=1)
    assert isinstance(excinfo.value.cause, ApplicationError)
    assert excinfo.value.cause.type == WORKER_UNAVAILABLE


async def test_a_database_that_fails_while_scanning_is_waited_for_once(
    env: WorkflowEnvironment, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workflows, "_RECORDS_TIMEOUT", timedelta(seconds=1))
    records = Records(down=True)
    images = [str(number) for number in range(30)]
    # The sandbox would import the module again, with its own limit.
    result = await _scan(env, images, _complete, records, runner=UnsandboxedWorkflowRunner())
    assert (result.status, result.images_completed) == ("completed", 30)
    # The first image's, tried again within its limit.
    assert 1 <= records.attempts <= 3


async def test_every_attempt_to_record_a_scan_has_the_same_time(env: WorkflowEnvironment) -> None:
    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        # A clock that is ahead.
        scanned_at = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        return TrivyImageScanResult(image=scan.image, status="completed", scanned_at=scanned_at)

    records = Records(failures=2)
    await _scan(env, ["a"], scanner, records)
    assert records.attempts == 3
    assert len(set(records.times)) == len(set(records.attempted_at)) == 1
    assert datetime.fromisoformat(records.times[0]) <= datetime.now(UTC)


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("2026-01-02T03:00:00+00:00", "2026-01-02T03:00:00+00:00"),
        ("2026-01-02T05:00:00+00:00", "2026-01-02T04:00:00+00:00"),
        ("", "2026-01-02T04:00:00+00:00"),
        ("soon", "2026-01-02T04:00:00+00:00"),
        ("2026-01-02T03:00:00", "2026-01-02T04:00:00+00:00"),
    ],
)
def test_a_scan_never_completes_in_the_future(reported: str, expected: str) -> None:
    assert completed_at(reported, datetime(2026, 1, 2, 4, tzinfo=UTC)).isoformat() == expected


async def test_a_scan_is_recorded_with_when_it_completed(env: WorkflowEnvironment) -> None:
    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        # An older worker does not say.
        scanned_at = "" if scan.image == "old" else "2026-01-02T03:04:05+00:00"
        return TrivyImageScanResult(image=scan.image, status="completed", scanned_at=scanned_at)

    records = Records()
    await _scan(env, ["new", "old"], scanner, records)
    new, old = records.results
    assert new.scanned_at == "2026-01-02T03:04:05+00:00"
    assert datetime.now(UTC) - datetime.fromisoformat(old.scanned_at) < timedelta(minutes=5)
    assert records.deletions == 1


async def test_without_a_rescan_time_every_image_is_scanned_and_recorded(env: WorkflowEnvironment) -> None:
    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        return TrivyImageScanResult(image=scan.image, status="completed")

    records = Records("a")
    result = await _scan(env, ["a"], scanner, records)
    assert (result.images_completed, records.lookups, records.recorded) == (1, [], ["a"])


async def test_images_are_scanned_when_the_records_cannot_be_used(env: WorkflowEnvironment) -> None:
    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        return TrivyImageScanResult(image=scan.image, status="completed")

    records = Records("a", down=True)
    result = await _scan(env, ["a", "b"], scanner, records, rescan_after_seconds=60)
    assert (result.status, result.images_completed) == ("completed", 2)
    # The lookup already found the database down.
    assert records.attempts == 0


async def test_an_image_with_a_recent_sbom_is_scanned_from_it(env: WorkflowEnvironment) -> None:
    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        # The worker did not find the SBOM of "lost".
        used = scan.use_sbom and scan.image != "lost"
        return TrivyImageScanResult(image=scan.image, status="completed", from_sbom=used)

    records = Records(use_sbom=("known", "lost"))
    result = await _scan(env, ["known", "lost", "new"], scanner, records, full_scan_after_seconds=90)
    assert records.lookups == [
        TrivyRecentScansInput(images=["known", "lost", "new"], max_age_seconds=0, max_sbom_age_seconds=90)
    ]
    assert {image.image: image.from_sbom for image in result.images} == {"known": True, "lost": False, "new": False}
    assert (result.images_completed, result.images_from_sbom) == (3, 1)


@activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
async def _resolve_platforms(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
    """``app:1`` stands for ``app@amd64`` and ``app@arm64``."""
    answers = []
    for image, platform in zip(request.images, request.platforms, strict=True):
        name = image.partition(":")[0]
        if platform == "s390x":
            answers.append(
                TrivyResolvedImage(
                    digest="index", error="no such platform", refused=True, reason="platform_not_available"
                )
            )
        elif name == "unreachable":
            answers.append(TrivyResolvedImage(error="503"))
        else:
            digest = platform or "amd64"
            answers.append(TrivyResolvedImage(image=f"{name}@{digest}", digest=digest, platform=digest))
    return TrivyResolveImagesResult(answers)


async def test_the_image_of_the_platform_asked_for_is_scanned(env: WorkflowEnvironment) -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        if scan.image == "broken@amd64":
            raise ApplicationError("broken", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed", digest=scan.image.rpartition("@")[2])

    records = Records()
    result = await _scan(
        env,
        ["app:1", "app:1", "app:1", "unreachable:1", "broken:1"],
        scanner,
        records,
        resolve=_resolve_platforms,
        platforms=["", "arm64", "s390x", "arm64", ""],
        retry_attempts=1,
    )
    assert scanned == ["app@amd64", "app@arm64", "broken@amd64"]
    # Under the names that were asked for, with the digest of what was scanned.
    assert [(image.image, image.platform, image.digest, image.status) for image in result.images] == [
        ("app:1", "s390x", "index", "refused"),
        ("unreachable:1", "arm64", "", "failed"),
        ("broken:1", "amd64", "amd64", "failed"),
        ("app:1", "amd64", "amd64", "completed"),
        ("app:1", "arm64", "arm64", "completed"),
    ]
    assert [image.reason for image in result.images] == ["platform_not_available", "", "scan_failed", "", ""]
    assert sorted(records.statuses) == sorted((image.image, image.status) for image in result.images)


async def test_a_failed_image_keeps_its_platform_when_it_is_tried_again(env: WorkflowEnvironment) -> None:
    scanned: list[str] = []

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append(scan.image)
        if scanned.count("app@arm64") == 1 and scan.image == "app@arm64":
            raise ApplicationError("once", type=SCAN_FAILED)
        return TrivyImageScanResult(image=scan.image, status="completed")

    result = await _scan(env, ["app:1", "app:1"], scanner, resolve=_resolve_platforms, platforms=["amd64", "arm64"])
    assert scanned == ["app@amd64", "app@arm64", "app@arm64"]
    assert (result.images_total, result.images_completed) == (2, 2)


async def test_records_are_used_for_the_digests_that_names_stand_for(env: WorkflowEnvironment) -> None:
    resolved: list[str] = []
    scanned: list[tuple[str, bool]] = []

    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        resolved.extend(request.images)
        return await _resolve_platforms(request)

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        scanned.append((scan.image, scan.use_sbom))
        return TrivyImageScanResult(image=scan.image, status="completed")

    records = Records("known@amd64", "skipped@amd64", use_sbom=("sbom@amd64", "due@amd64"))
    images = ["known@amd64", "skipped:1", "sbom@amd64", "due:1"]
    result = await _scan(env, images, scanner, records, resolve=resolve, rescan_after_seconds=60)
    # A digest with a record is one platform's already, and needs no registry.
    assert resolved == ["skipped:1", "due:1"]
    assert scanned == [("sbom@amd64", True), ("due@amd64", True)]
    assert {image.image: image.status for image in result.images} == {
        "known@amd64": "skipped",
        "skipped:1": "skipped",
        "sbom@amd64": "completed",
        "due:1": "completed",
    }


async def test_a_tag_uses_the_recent_scan_of_a_digest_in_the_same_batch(env: WorkflowEnvironment) -> None:
    images = ["app@amd64", "app:1", "banned@amd64", "banned:1"]
    records = Records("app@amd64", "banned@amd64")
    result = await _scan(env, images, _complete, records, resolve=_resolve_platforms, rescan_after_seconds=60)
    assert [(image.image, image.status) for image in result.images if image.image.startswith("app")] == [
        ("app@amd64", "skipped"),
        ("app:1", "skipped"),
    ]
    # Only what the worker allows is shown without a scan.
    assert {image.image: image.status for image in result.images}["banned@amd64"] == "refused"


async def test_a_worker_that_cannot_look_up_platforms_scans_the_images_as_named(env: WorkflowEnvironment) -> None:
    result = await _scan(env, ["a:1"], _complete, resolve=None, platforms=["linux/arm64"])
    assert [(image.image, image.status) for image in result.images] == [("a:1", "completed")]


async def test_a_lookup_that_breaks_is_a_failure_and_not_a_refusal(env: WorkflowEnvironment) -> None:
    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        raise RuntimeError("out of memory")

    result = await _scan(env, ["a:1"], _complete, resolve=resolve, retry_attempts=1)
    (image,) = result.images
    assert (image.status, "out of memory" in image.error, image.reason) == ("failed", True, "lookup_failed")


async def test_an_attempt_is_recorded_with_the_platform_that_was_asked_for(env: WorkflowEnvironment) -> None:
    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        """Finds a variant of each platform but one."""
        return TrivyResolveImagesResult(
            [
                TrivyResolvedImage(error="none", refused=True, digest="index")
                if platform == "linux/none"
                else TrivyResolvedImage(image=f"app@{platform}", digest=platform, platform=f"{platform}/v9")
                for platform in request.platforms
            ]
        )

    records = Records("banned@1")
    images, platforms = ["app:1"] * 3 + ["banned@1"], ["linux/arm", "linux/none", "", "linux/amd64"]
    await _scan(env, images, _complete, records, resolve=resolve, platforms=platforms, rescan_after_seconds=60)
    assert sorted(records.platforms) == [
        ("app:1", "", "completed"),
        ("app:1", "linux/arm", "completed"),
        ("app:1", "linux/none", "refused"),
        ("banned@1", "linux/amd64", "refused"),
    ]


async def test_a_failed_lookup_is_recorded_as_of_when_it_failed(env: WorkflowEnvironment) -> None:
    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        failed = TrivyResolvedImage(digest="index", error="503", reason="lookup_failed")
        if len(request.images) == 1:
            began.append(datetime.now(UTC))
            await asyncio.sleep(1)
            return TrivyResolveImagesResult([failed])
        return TrivyResolveImagesResult([failed, replace(failed, not_reached=True)])

    began: list[datetime] = []
    records = Records()
    result = await _scan(
        env, ["a", "b"], _complete, records, resolve=resolve, platforms=["linux/arm64", ""], retry_attempts=1
    )
    first, second = (datetime.fromisoformat(at) for at in records.attempted_at)
    assert first <= began[0] < second
    # Nothing was chosen, so it says what was asked for.
    assert [(image.image, image.platform) for image in result.images] == [("a", "linux/arm64"), ("b", "")]


async def test_slow_lookups_do_not_use_up_the_turns_of_other_images(env: WorkflowEnvironment) -> None:
    asked: list[list[str]] = []

    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        """Gets to two images before the time is up."""
        asked.append(request.images)
        late = TrivyResolvedImage(error="took too long", reason=ScanReason.LOOKUP_FAILED)
        begun = [late if image.startswith("slow") else TrivyResolvedImage(image=image) for image in request.images[:2]]
        return TrivyResolveImagesResult(begun + [replace(late, not_reached=True)] * (len(request.images) - 2))

    result = await _scan(env, ["slow1", "slow2", "slow3", "a", "b"], _complete, resolve=resolve, retry_attempts=1)
    assert asked == [["slow1", "slow2", "slow3", "a", "b"], ["slow3", "a", "b"], ["b"]]
    assert {image.image: image.status for image in result.images} == {
        **dict.fromkeys(["slow1", "slow2", "slow3"], "failed"),
        **dict.fromkeys(["a", "b"], "completed"),
    }


async def test_a_worker_that_gets_to_no_image_is_not_asked_forever(env: WorkflowEnvironment) -> None:
    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve(request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        return TrivyResolveImagesResult([TrivyResolvedImage(error="late", not_reached=True)] * len(request.images))

    result = await _scan(env, ["a", "b"], _complete, resolve=resolve, retry_attempts=1)
    assert [image.status for image in result.images] == ["failed", "failed"]


async def test_the_reason_is_the_code_the_worker_gave(env: WorkflowEnvironment) -> None:
    details: dict[str, tuple[object, ...]] = {
        "large": (ScanReason.IMAGE_TOO_LARGE,),
        "old-worker": (),
        "new-worker": ("not_known_here",),
        "odd": ({"a": 1},),
    }

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scanner(scan: TrivyImageScanInput) -> TrivyImageScanResult:
        if scan.image == "slow":
            raise ApplicationError("late", ScanReason.TIMED_OUT, type=SCAN_FAILED)
        if scan.image == "broken":
            raise RuntimeError("bug")
        raise ApplicationError("no", *details[scan.image], type=IMAGE_REFUSED)

    result = await _scan(env, [*details, "slow", "broken"], scanner, retry_attempts=1)
    assert {image.image: image.reason for image in result.images} == {
        "large": "image_too_large",
        # Refused, and it did not say why in a way this version knows.
        "old-worker": "",
        "new-worker": "",
        "odd": "",
        "slow": "timed_out",
        "broken": "scan_failed",
    }
