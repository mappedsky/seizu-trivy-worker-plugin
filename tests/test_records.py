import importlib
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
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
from seizu_trivy_worker_plugin.payloads import MAX_SCAN_AGE_HOURS, TrivyImageScanResult, TrivyRecentScansInput
from seizu_trivy_worker_plugin.plugin import PLUGIN
from seizu_trivy_worker_plugin.records import (
    delete_old_records,
    find_recent_scans,
    image_scans,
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


def _migrate(connection: sa.Connection) -> None:
    migration = importlib.import_module("seizu_trivy_worker_plugin.migrations.0001_image_scans")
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
            .values(scanned_at=datetime.now(UTC) - timedelta(hours=hours))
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
    assert datetime.fromisoformat(scan["scanned_at"]).tzinfo is not None
    assert scan["full_scanned_at"] == scan["scanned_at"]
    scans = {scan["digest"]: scan for scan in await IMAGE_SCANS.read(None)}
    assert set(scans) == {A, B} and scans[B]["full_scanned_at"] is None
    assert await IMAGE_SCANS.read(["sha256:" + "c" * 64]) == []
