import importlib
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from seizu_trivy_worker_plugin import records
from seizu_trivy_worker_plugin.graph import IMAGE_SCANS
from seizu_trivy_worker_plugin.payloads import (
    MAX_SCAN_AGE_HOURS,
    ScanReason,
    TrivyImageScanResult,
    TrivyRecentScansInput,
    TrivyRecordAttemptInput,
)
from seizu_trivy_worker_plugin.plugin import PLUGIN
from seizu_trivy_worker_plugin.records import (
    delete_old_records,
    find_recent_scans,
    image_scans,
    record_attempt,
    record_scan,
)

A = "sha256:" + "a" * 64
B = "sha256:" + "b" * 64
HOUR = 3600
A_IMAGE = f"ghcr.io/acme/app@{A}"


# What was queued for graph sync.
queued: list[tuple[str, str, list[str]]] = []


async def _enqueue(connection: AsyncConnection, plugin: str, dataset: str, keys: Iterable[str]) -> None:
    assert connection.in_transaction()
    queued.append((plugin, dataset, list(keys)))


def _migrate(connection: sa.Connection, *names: str) -> None:
    for name in names or ("0001_image_scans", "0002_last_attempts", "0003_reasons", "0004_requested_platforms"):
        migration = importlib.import_module(f"seizu_trivy_worker_plugin.migrations.{name}")
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()


@pytest.fixture(autouse=True)
async def database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'seizu.db'}")

    @asynccontextmanager
    async def transaction() -> AsyncIterator[AsyncConnection]:
        async with engine.begin() as connection:
            yield connection

    async with engine.begin() as connection:
        await connection.run_sync(_migrate)
    monkeypatch.setattr(records, "database_transaction", transaction)
    monkeypatch.setattr(records, "enqueue_graph_sync", _enqueue)
    queued.clear()
    yield engine
    await engine.dispose()


def _completed(digest: str, **values: object) -> TrivyImageScanResult:
    result = TrivyImageScanResult(
        image=f"ghcr.io/acme/app@{digest}",
        status="completed",
        digest=digest,
        report=f"{digest}.json",
        vulnerabilities={"HIGH": 2},
        scanned_at=datetime.now(UTC).isoformat(),
        sbom_saved=not values.get("from_sbom"),
    )
    for name, value in values.items():
        setattr(result, name, value)
    return result


async def _age(engine: AsyncEngine, digest: str, hours: float) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            sa.update(image_scans)
            .where(image_scans.c.digest == digest)
            .values(
                scanned_at=datetime.now(UTC) - timedelta(hours=hours),
                last_attempted_at=datetime.now(UTC) - timedelta(hours=hours),
            )
        )


async def _age_full_scan(engine: AsyncEngine, digest: str, hours: float) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            sa.update(image_scans)
            .where(image_scans.c.digest == digest)
            .values(full_scanned_at=datetime.now(UTC) - timedelta(hours=hours))
        )


async def test_the_migration_creates_the_table_the_activities_use(database: AsyncEngine) -> None:
    async with database.connect() as connection:
        columns = await connection.run_sync(lambda sync: sa.inspect(sync).get_columns(image_scans.name))
    assert {(column["name"], column["nullable"]) for column in columns} == {
        (column.name, column.nullable) for column in image_scans.columns
    }


async def test_only_images_scanned_recently_enough_are_found(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    await record_scan(_completed(B))
    await _age(database, B, hours=3)
    images = [f"ghcr.io/acme/app@{A}", f"ghcr.io/acme/app@{B}", "ghcr.io/acme/app@sha256:" + "c" * 64]

    found = (await find_recent_scans(TrivyRecentScansInput(images=images, max_age_seconds=2 * HOUR))).skipped
    assert [(scan.image, scan.status, scan.digest) for scan in found] == [(images[0], "skipped", A)]
    assert (found[0].report, found[0].vulnerabilities) == (f"{A}.json", {"HIGH": 2})
    assert datetime.fromisoformat(found[0].scanned_at)

    found = (await find_recent_scans(TrivyRecentScansInput(images=images, max_age_seconds=4 * HOUR))).skipped
    assert [scan.image for scan in found] == images[:2]


async def test_a_digest_is_found_in_every_registry_and_a_tag_never(database: AsyncEngine) -> None:
    await record_scan(_completed(A, image="ghcr.io/acme/app:latest"))
    images = ["ghcr.io/acme/app:latest", f"mirror.example.com/app@{A}", f"ghcr.io/acme/app:latest@{A}"]
    found = await find_recent_scans(TrivyRecentScansInput(images=images, max_age_seconds=HOUR))
    assert [scan.image for scan in found.skipped] == images[1:]


def _ago(hours: float) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours)).isoformat()


async def _record(engine: AsyncEngine) -> sa.Row[Any]:
    async with engine.connect() as connection:
        return (await connection.execute(sa.select(image_scans))).one()


async def test_an_older_scan_recorded_late_does_not_replace_a_newer_one(database: AsyncEngine) -> None:
    await record_scan(_completed(A, scanned_at=_ago(1), from_sbom=True, vulnerabilities={"LOW": 1}))
    newer = await _record(database)
    await record_scan(_completed(A, scanned_at=_ago(3)))
    row = await _record(database)
    assert (row.vulnerabilities, row.scanned_at) == ({"LOW": 1}, newer.scanned_at)
    # It is still the last full scan, which the newer one was not.
    assert newer.full_scanned_at is None and row.full_scanned_at is not None
    full = row.full_scanned_at
    await record_scan(_completed(A, scanned_at=_ago(5)))
    assert (await _record(database)).full_scanned_at == full


async def test_recording_a_scan_again_does_not_make_it_newer(database: AsyncEngine) -> None:
    scan = _completed(A, scanned_at=_ago(3))
    await record_scan(scan)
    await record_scan(scan)
    assert await _find(2, 0) == ([], [])


async def test_a_full_scan_whose_sbom_was_not_saved_offers_none(database: AsyncEngine) -> None:
    await record_scan(_completed(A, sbom_saved=False))
    assert await _find(0, 160) == ([], [])


async def test_zero_finds_nothing_even_when_a_scan_is_recorded_meanwhile(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    # As if recorded after the lookup took the time.
    await _age(database, A, hours=-1)
    await _age_full_scan(database, A, hours=-1)
    assert await _find(0, 0) == ([], [])


async def test_a_later_scan_replaces_the_record_and_old_ones_are_deleted(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    await record_scan(_completed(B))
    await _age(database, A, hours=5)
    await _age(database, B, hours=MAX_SCAN_AGE_HOURS + 1)
    await record_scan(_completed(A, vulnerabilities={"LOW": 1}))
    await delete_old_records()
    async with database.connect() as connection:
        rows = (await connection.execute(sa.select(image_scans))).all()
    assert [(row.digest, row.vulnerabilities) for row in rows] == [(A, {"LOW": 1})]
    found = await find_recent_scans(TrivyRecentScansInput(images=[f"x/app@{A}"], max_age_seconds=HOUR))
    assert len(found.skipped) == 1


async def _find(max_age_hours: int, max_sbom_age_hours: int) -> tuple[list[str], list[str]]:
    found = await find_recent_scans(
        TrivyRecentScansInput(
            images=[A_IMAGE], max_age_seconds=max_age_hours * HOUR, max_sbom_age_seconds=max_sbom_age_hours * HOUR
        )
    )
    return [scan.image for scan in found.skipped], found.use_sbom


async def test_an_image_due_again_uses_its_sbom_until_a_full_scan_is_due(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    await _age(database, A, hours=30)
    await _age_full_scan(database, A, hours=30)
    assert await _find(20, 160) == ([], [A_IMAGE])
    assert await _find(20, 24) == ([], [])
    assert await _find(20, 0) == ([], [])
    # Both are recent enough: nothing to scan.
    assert await _find(48, 160) == ([A_IMAGE], [])
    # Every image, from its SBOM.
    assert await _find(0, 160) == ([], [A_IMAGE])


async def test_a_scan_from_an_sbom_does_not_put_off_the_full_scan(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    await _age_full_scan(database, A, hours=200)
    await record_scan(_completed(A, from_sbom=True))
    assert await _find(20, 160) == ([A_IMAGE], [])
    assert await _find(0, 160) == ([], [])
    await record_scan(_completed(A))
    assert await _find(0, 160) == ([], [A_IMAGE])


async def test_a_full_scan_is_due_when_the_last_one_is_unknown(database: AsyncEngine) -> None:
    await record_scan(_completed(A, from_sbom=True))
    assert await _find(0, 160) == ([], [])


async def test_recorded_and_deleted_scans_are_queued_for_graph_sync(database: AsyncEngine) -> None:
    await record_scan(_completed(A))
    await record_scan(_completed(B))
    await _age(database, B, hours=MAX_SCAN_AGE_HOURS + 1)
    await delete_old_records()
    assert queued == [("trivy", "image_scans", [digest]) for digest in (A, B, B)]
    # The names Seizu knows the dataset by.
    assert (PLUGIN.name, IMAGE_SCANS.name) == ("trivy", "image_scans")


async def test_graph_sync_reads_what_the_dataset_declares(database: AsyncEngine) -> None:
    await record_scan(_completed(A, vulnerabilities={"CRITICAL": 1, "LOW": 4}))
    await record_scan(_completed(B, from_sbom=True, vulnerabilities={}))
    (scan,) = await IMAGE_SCANS.read([A])
    assert set(scan) == set(IMAGE_SCANS.properties)
    assert (scan["digest"], scan["image"]) == (A, A_IMAGE)
    assert [scan[name] for name in ("critical", "high", "medium", "low", "unknown")] == [1, 0, 0, 4, 0]
    assert scan["status"] == "completed" and scan["last_attempted_at"] == scan["scanned_at"]
    assert abs(datetime.now(UTC) - datetime.fromisoformat(scan["scanned_at"])) < timedelta(minutes=5)
    assert scan["full_scanned_at"] == scan["scanned_at"]
    scans = {scan["digest"]: scan for scan in await IMAGE_SCANS.read(None)}
    assert set(scans) == {A, B} and scans[B]["full_scanned_at"] is None
    assert await IMAGE_SCANS.read(["sha256:" + "c" * 64]) == []


async def _attempt(status: str, hours_ago: float, image: str = A_IMAGE) -> None:
    result = TrivyImageScanResult(image=image, status=status, error="secret.internal refused")
    await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(hours_ago)))


async def test_a_failed_attempt_keeps_the_last_scan_and_does_not_decide_what_is_skipped(database: AsyncEngine) -> None:
    await record_scan(_completed(A, scanned_at=_ago(30)))
    before = await _record(database)
    await _attempt("failed", 1)
    row = await _record(database)
    assert (row.status, row.last_attempted_at > before.last_attempted_at) == ("failed", True)
    assert (row.scanned_at, row.full_scanned_at, row.vulnerabilities, row.report) == (
        before.scanned_at,
        before.full_scanned_at,
        before.vulnerabilities,
        before.report,
    )
    # Due by its last completed scan, and still skipped if that is recent enough.
    assert await _find(20, 160) == ([], [A_IMAGE])
    assert await _find(48, 160) == ([A_IMAGE], [])


async def test_an_image_never_scanned_successfully_is_kept_and_always_due(database: AsyncEngine) -> None:
    await _attempt("refused", 1)
    assert await _find(MAX_SCAN_AGE_HOURS, MAX_SCAN_AGE_HOURS) == ([], [])
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["status"], node["scanned_at"], node["full_scanned_at"]) == ("refused", None, None)
    assert [node[name] for name in ("critical", "high", "medium", "low", "unknown")] == [None] * 5
    assert "secret.internal" not in str(node)
    # Its first completed scan fills in the rest, whatever the Trivy worker's clock says.
    result = _completed(A, scanned_at=_ago(2))
    await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(0)))
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["status"], node["high"], node["low"]) == ("completed", 2, 0)
    assert await _find(20, 160) == ([A_IMAGE], [])


async def test_an_older_attempt_recorded_late_does_not_replace_a_newer_status(database: AsyncEngine) -> None:
    await _attempt("failed", 1)
    await _attempt("refused", 3, image=f"mirror.example.com/app@{A}")
    row = await _record(database)
    assert (row.status, row.image) == ("failed", A_IMAGE)
    # A scan that completed before the failure is still the last scan.
    await record_scan(_completed(A, scanned_at=_ago(2)))
    row = await _record(database)
    assert (row.status, row.vulnerabilities) == ("failed", {"HIGH": 2})


async def test_a_failed_image_named_by_tag_is_not_recorded(database: AsyncEngine) -> None:
    await _attempt("failed", 1, image="ghcr.io/acme/app:latest")
    assert await IMAGE_SCANS.read(None) == [] and queued == []


async def test_records_are_deleted_by_their_last_attempt(database: AsyncEngine) -> None:
    await _attempt("failed", MAX_SCAN_AGE_HOURS + 1)
    await record_scan(_completed(B, scanned_at=_ago(MAX_SCAN_AGE_HOURS + 1)))
    await _attempt("failed", 1, image=f"ghcr.io/acme/app@{B}")
    await delete_old_records()
    assert [node["digest"] for node in await IMAGE_SCANS.read(None)] == [B]


async def test_scans_recorded_before_attempts_were_are_completed_ones(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'old.db'}")
    insertion = sa.text(
        "INSERT INTO plugin_trivy__image_scans (digest, image, report, vulnerabilities, duration_seconds, scanned_at)"
        " VALUES (:digest, 'app', 'r', '{}', 1, :time)"
    )
    async with engine.begin() as connection:
        await connection.run_sync(_migrate, "0001_image_scans")
        await connection.execute(insertion, {"digest": A, "time": "2026-01-02 03:04:05.000000"})
        await connection.run_sync(_migrate, "0002_last_attempts", "0003_reasons", "0004_requested_platforms")
        # A worker of the previous version, during an upgrade.
        await connection.execute(insertion, {"digest": B, "time": "2026-01-02 03:04:05.000000"})
        rows = {row.digest: row for row in await connection.execute(sa.select(image_scans))}
    await engine.dispose()
    assert (rows[A].status, rows[B].status) == ("completed", "completed")
    assert rows[A].last_attempted_at == rows[A].scanned_at


async def test_the_record_of_an_index_goes_once_its_platforms_image_has_one(database: AsyncEngine) -> None:
    index = f"ghcr.io/acme/app@{B}"
    await _attempt("refused", 2, image=index)
    queued.clear()
    # The name is still the index's, and the digest the image's.
    await record_attempt(TrivyRecordAttemptInput(_completed(A, image=index), attempted_at=_ago(1)))
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["digest"], node["image"], node["status"]) == (A, index, "completed")
    assert queued == [("trivy", "image_scans", [A, B])]


async def test_a_platform_that_is_missing_stays_recorded_while_others_are_scanned(database: AsyncEngine) -> None:
    index = f"ghcr.io/acme/app@{B}"

    async def refuse(reason: str, hours_ago: float) -> None:
        result = TrivyImageScanResult(image=index, status="refused", digest=B, reason=reason)
        await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(hours_ago)))

    async def scan_other(status: str, hours_ago: float) -> list[str]:
        result = replace(_completed(A, image=index), status=status)
        await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(hours_ago)))
        return sorted(node["digest"] for node in await IMAGE_SCANS.read(None))

    await refuse("platform_not_available", 5)
    # Recorded late, and then on time.
    assert await scan_other("failed", 6) == [A, B]
    assert await scan_other("completed", 1) == [A, B]
    # Nothing has asked for it in a while.
    assert await scan_other("completed", -24 * 8) == [A]
    # A lookup that failed is out of date once one succeeds, and not before.
    await refuse("lookup_failed", 5)
    assert await scan_other("completed", 6) == [A, B]
    assert await scan_other("completed", 4) == [A]


async def test_a_completed_scan_is_never_taken_for_the_record_of_an_index(database: AsyncEngine) -> None:
    await record_scan(_completed(B))
    await record_scan(_completed(A, image=f"ghcr.io/acme/app@{B}"))
    assert {node["digest"] for node in await IMAGE_SCANS.read(None)} == {A, B}


async def test_a_failed_image_named_by_tag_is_recorded_if_its_digest_is_known(database: AsyncEngine) -> None:
    result = TrivyImageScanResult(image="ghcr.io/acme/app:latest", status="failed", digest=A)
    await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(1)))
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["digest"], node["image"], node["status"]) == (A, "ghcr.io/acme/app:latest", "failed")


async def test_the_reason_is_that_of_the_last_attempt(database: AsyncEngine) -> None:
    async def attempt(status: str, reason: str, hours_ago: float) -> str | None:
        result = TrivyImageScanResult(image=A_IMAGE, status=status, reason=reason)
        await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(hours_ago)))
        (node,) = await IMAGE_SCANS.read(None)
        reason_now: str | None = node["reason"]
        return reason_now

    assert await attempt("refused", "image_too_large", 5) == "image_too_large"
    assert await attempt("failed", "timed_out", 4) == "timed_out"
    # Recorded late.
    assert await attempt("refused", "registry_not_allowed", 6) == "timed_out"
    # Only the codes an admin has agreed to, whatever a worker sends.
    assert await attempt("failed", "could not reach secret.internal", 3) is None
    await attempt("failed", "scan_failed", 2)
    await record_attempt(TrivyRecordAttemptInput(_completed(A), attempted_at=_ago(0)))
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["status"], node["reason"]) == ("completed", None)


async def test_each_platform_of_a_tag_has_its_own_attempt(database: AsyncEngine) -> None:
    async def attempt(digest: str, platform: str, hours_ago: float) -> None:
        result = _completed(digest, image="ghcr.io/acme/app:1")
        await record_attempt(TrivyRecordAttemptInput(result, _ago(hours_ago), platform))

    async def platforms() -> dict[str, str | None]:
        return {node["digest"]: node["requested_platform"] for node in await IMAGE_SCANS.read(None)}

    await attempt(A, "linux/amd64", 3)
    await attempt(B, "linux/arm64", 2)
    assert await platforms() == {A: "linux/amd64", B: "linux/arm64"}
    # Goes with the name, which is the last attempt's.
    await attempt(A, "linux/s390x", 4)
    assert (await platforms())[A] == "linux/amd64"
    await attempt(A, "", 1)
    assert (await platforms())[A] is None


async def test_a_completed_scan_has_no_reason_whoever_recorded_it(database: AsyncEngine) -> None:
    result = TrivyImageScanResult(image=A_IMAGE, status="refused", reason="image_too_large")
    await record_attempt(TrivyRecordAttemptInput(result, attempted_at=_ago(1)))
    # As a version without reasons does, while Seizu is being upgraded.
    async with database.begin() as connection:
        await connection.execute(sa.update(image_scans).values(status="completed"))
    (node,) = await IMAGE_SCANS.read(None)
    assert (node["status"], node["reason"]) == ("completed", None)


def test_every_reason_fits_its_column() -> None:
    assert max(map(len, ScanReason)) <= 32
