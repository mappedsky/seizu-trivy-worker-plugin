import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, replace
from typing import Any

import pytest
from temporalio import activity
from temporalio.client import WorkflowExecutionStatus, WorkflowFailureError
from temporalio.exceptions import ApplicationError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from seizu_trivy_worker_plugin import workflows
from seizu_trivy_worker_plugin.payloads import (
    IMAGE_REFUSED,
    REPORT_NOT_SAVED,
    SCAN_FAILED,
    SCAN_IMAGE_ACTIVITY,
    WORKER_UNAVAILABLE,
    TrivyImageScanInput,
    TrivyImageScanResult,
    TrivyScanInput,
    TrivyScanProgress,
    TrivyScanResult,
)
from seizu_trivy_worker_plugin.workflows import WORKFLOWS, TrivyImageScanWorkflow, add_results, next_input


@pytest.fixture
async def env() -> AsyncIterator[WorkflowEnvironment]:
    async with await WorkflowEnvironment.start_local() as environment:
        yield environment


async def _scan(
    env: WorkflowEnvironment, images: list[str], scanner: Callable[..., Any] | None, **options: Any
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
        async with Worker(env.client, task_queue=queue, workflows=WORKFLOWS):
            return await env.client.execute_workflow(
                TrivyImageScanWorkflow.run, workflow_input, id=str(uuid.uuid4()), task_queue=queue
            )

    if scanner is None:
        return await run()
    async with Worker(env.client, task_queue=scan_queue, activities=[scanner]):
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
    carried = next_input(scan, names[1000:], progress)
    assert 1_800_000 < len(json.dumps(asdict(carried))) < 2_000_000
    assert carried.images == names[1000:]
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
    # A server that suggests it after every batch.
    async with await WorkflowEnvironment.start_local(
        dev_server_extra_args=["--dynamic-config-value", "limit.historyCount.suggestContinueAsNew=5"]
    ) as env:
        scan = TrivyScanInput(
            scheduled_query_id="sq-1",
            images=images,
            activity_task_queue="trivy",
            retry_attempts=2,
            retry_wait_seconds=0,
            parallel_scans=20,
        )
        async with (
            Worker(env.client, task_queue="seizu", workflows=WORKFLOWS),
            Worker(env.client, task_queue="trivy", activities=[scanner]),
        ):
            handle = await env.client.start_workflow(TrivyImageScanWorkflow.run, scan, id="long", task_queue="seizu")
            result = await handle.result()
        first = env.client.get_workflow_handle("long", run_id=handle.first_execution_run_id)
        assert (await first.describe()).status == WorkflowExecutionStatus.CONTINUED_AS_NEW
    assert sorted(scanned) == sorted([*images, "7", "gone"])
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
