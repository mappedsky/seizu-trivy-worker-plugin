import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest
from temporalio import activity
from temporalio.client import WorkflowFailureError
from temporalio.exceptions import ApplicationError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from seizu_trivy_worker_plugin.payloads import (
    IMAGE_REFUSED,
    REPORT_NOT_SAVED,
    SCAN_FAILED,
    SCAN_IMAGE_ACTIVITY,
    WORKER_UNAVAILABLE,
    TrivyImageScanInput,
    TrivyImageScanResult,
    TrivyScanInput,
    TrivyScanResult,
)
from seizu_trivy_worker_plugin.workflows import TrivyImageScanWorkflow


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
        **{"queue_wait_seconds": 30, **options},
    )

    async def run() -> TrivyScanResult:
        async with Worker(env.client, task_queue=queue, workflows=[TrivyImageScanWorkflow]):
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

    result = await _scan(env, ["refused", "broken", "good"], scanner)
    assert result.status == "completed_with_errors"
    assert [(image.image, image.status) for image in result.images] == [
        ("refused", "failed"),
        ("broken", "failed"),
        ("good", "completed"),
    ]
    assert result.images[0].error == "not allowed"
    long_error = result.images[1].error
    assert len(long_error) < 510
    assert long_error.startswith("what failed") and long_error.endswith("the reason")
    assert result.images[2].vulnerabilities == {"HIGH": 2}
    # Only the failure that could be temporary is tried again.
    assert attempts == ["refused", "broken", "broken", "good"]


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
