"""The last completed scan of each image, and how the last attempt ended, in Seizu's database.

These activities run in Seizu's Temporal worker, which has the database. The Trivy
worker has no access to it.

A scan is recorded under the image's digest, as its report is. A failed or refused attempt
changes only ``status``, ``reason``, ``last_attempted_at``, ``image`` and
``requested_platform``, never what says when an image was scanned, so the next run tries it again.
"""

import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import sqlalchemy as sa
from reporting.workflow_plugins import database_transaction, enqueue_graph_sync
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection
from temporalio import activity

from seizu_trivy_worker_plugin.payloads import (
    DELETE_OLD_RECORDS_ACTIVITY,
    FIND_RECENT_SCANS_ACTIVITY,
    IMAGE_COMPLETED,
    IMAGE_SKIPPED,
    MAX_SCAN_AGE_HOURS,
    RECORD_ATTEMPT_ACTIVITY,
    RECORD_SCAN_ACTIVITY,
    ScanReason,
    TrivyImageScanResult,
    TrivyRecentScansInput,
    TrivyRecentScansResult,
    TrivyRecordAttemptInput,
    known_reason,
)

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
# Records deleted at once. The next scan deletes more.
_MAX_DELETED = 5000
# How long an index's missing platform stays recorded once nothing asks for it. Above the time a
# scan takes, in which another platform of the index can complete long after the refusal.
_REFUSAL_KEPT = timedelta(days=7)
_SEVERITIES = ("critical", "high", "medium", "low", "unknown")

# Matches the revisions in ``migrations``.
image_scans = sa.Table(
    "plugin_trivy__image_scans",
    sa.MetaData(),
    sa.Column("digest", sa.String(71), primary_key=True),
    sa.Column("image", sa.Text, nullable=False),
    # Of the last completed scan. None if there is no record of one.
    sa.Column("report", sa.Text, nullable=True),
    sa.Column("vulnerabilities", sa.JSON, nullable=True),
    sa.Column("duration_seconds", sa.Float, nullable=True),
    sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=True),
    # The last scan that read the image itself and saved its SBOM. None if there is no record of one.
    sa.Column("full_scanned_at", sa.DateTime(timezone=True), nullable=True),
    # How the last attempt ended: completed, failed or refused. Says nothing about whether to scan again.
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("last_attempted_at", sa.DateTime(timezone=True), nullable=False),
    # Why that attempt failed or was refused, as a ScanReason. None if it completed, or that is not known.
    sa.Column("reason", sa.String(32), nullable=True),
    # The platform asked for with ``image``. None if none was, or that is not known.
    sa.Column("requested_platform", sa.Text, nullable=True),
)


def _digest(image: str) -> str | None:
    """The digest ``image`` is named by, which can be that of a multi-platform index. None for a tag."""
    digest = image.rpartition("@")[2]
    return digest if _DIGEST_RE.fullmatch(digest) else None


def _within(column: sa.Column[Any], now: datetime, seconds: int) -> sa.ColumnElement[bool]:
    """Whether ``column`` is less than ``seconds`` old. Never for 0, also for a scan recorded after ``now``."""
    return column > now - timedelta(seconds=seconds) if seconds else sa.false()


@activity.defn(name=FIND_RECENT_SCANS_ACTIVITY)
async def find_recent_scans(request: TrivyRecentScansInput) -> TrivyRecentScansResult:
    """Which images to skip, with their last scan's findings, and which to scan from their SBOM.

    Only images named by digest have an answer. One that has was scanned, so it is one platform's.
    A digest matches in every registry. Whether an image may be scanned at all is for the
    Trivy worker to say, before its findings are used.
    """
    digests = {image: digest for image in request.images if (digest := _digest(image))}
    if not digests:
        return TrivyRecentScansResult()
    now = datetime.now(UTC)
    recent = _within(image_scans.c.scanned_at, now, request.max_age_seconds)
    has_sbom = _within(image_scans.c.full_scanned_at, now, request.max_sbom_age_seconds)
    async with database_transaction() as connection:
        rows = await connection.execute(
            sa.select(image_scans, recent.label("recent")).where(
                image_scans.c.digest.in_(set(digests.values())), sa.or_(recent, has_sbom)
            )
        )
        scans = {row.digest: row for row in rows}
    result = TrivyRecentScansResult()
    for image, digest in digests.items():
        if (scan := scans.get(digest)) is None:
            continue
        if not scan.recent:
            result.use_sbom.append(image)
            continue
        result.skipped.append(
            TrivyImageScanResult(
                image=image,
                status=IMAGE_SKIPPED,
                digest=digest,
                report=scan.report,
                vulnerabilities=scan.vulnerabilities,
                scanned_at=scan.scanned_at.isoformat(),
            )
        )
    return result


@activity.defn(name=RECORD_SCAN_ACTIVITY)
async def record_scan(result: TrivyImageScanResult) -> None:
    """Record a completed scan, for a workflow that started before attempts were recorded."""
    await record_attempt(TrivyRecordAttemptInput(result=result, attempted_at=result.scanned_at))


@activity.defn(name=RECORD_ATTEMPT_ACTIVITY)
async def record_attempt(attempt: TrivyRecordAttemptInput) -> None:
    """Record how an attempt ended, and a completed scan by when it completed: ``scanned_at``, not when this runs.

    One that is recorded late changes nothing that a newer one said. A failed or refused image
    whose digest is not known is not recorded.
    """
    result = attempt.result
    named = _digest(result.image)
    digest = result.digest or named
    if digest is None:
        return
    # The times are as the workflow set them. Not compared with this clock: every try must record the same.
    values: dict[str, Any] = {
        "digest": digest,
        "image": result.image,
        "status": result.status,
        "last_attempted_at": datetime.fromisoformat(attempt.attempted_at),
        "reason": known_reason(result.reason) or None,
        "requested_platform": attempt.requested_platform or None,
    }
    completed = result.status == IMAGE_COMPLETED
    if completed:
        scanned_at = datetime.fromisoformat(result.scanned_at)
        values |= {
            "report": result.report,
            "vulnerabilities": result.vulnerabilities,
            "duration_seconds": result.duration_seconds,
            "scanned_at": scanned_at,
            "full_scanned_at": scanned_at if result.sbom_saved and not result.from_sbom else None,
        }
    insertion = insert(image_scans).values(values)
    old, new = image_scans.c, insertion.excluded

    def replaced(is_newer: sa.ColumnElement[bool], *names: str) -> dict[str, sa.ColumnElement[Any]]:
        return {name: sa.case((is_newer, new[name]), else_=old[name]) for name in names}

    is_newer = new.last_attempted_at >= old.last_attempted_at
    changes = replaced(is_newer, "image", "requested_platform", "status", "reason", "last_attempted_at")
    if completed:
        # On their own: attempts are timed by another clock than scans, and the older of two
        # overlapping scans can be the only full one.
        is_newer_scan = sa.or_(old.scanned_at.is_(None), new.scanned_at >= old.scanned_at)
        changes |= replaced(is_newer_scan, "report", "vulnerabilities", "duration_seconds", "scanned_at")
        is_newer_full = sa.or_(old.full_scanned_at.is_(None), new.full_scanned_at > old.full_scanned_at)
        changes |= replaced(is_newer_full, "full_scanned_at")
    async with database_transaction() as connection:
        await connection.execute(insertion.on_conflict_do_update(index_elements=[old.digest], set_=changes))
        changed = [digest]
        if named and named != digest:
            # The digest of a multi-platform index, recorded when no platform could be chosen. The
            # platform's image has a record of its own now, but another platform may still be missing.
            attempted_at = values["last_attempted_at"]
            is_missing_platform = old.reason.is_not_distinct_from(ScanReason.PLATFORM_NOT_AVAILABLE.value)
            obsolete = sa.case(
                (is_missing_platform, old.last_attempted_at < attempted_at - _REFUSAL_KEPT),
                else_=old.last_attempted_at <= attempted_at,
            )
            changed += await connection.scalars(
                sa.delete(image_scans)
                .where(old.digest == named, old.scanned_at.is_(None), obsolete)
                .returning(old.digest)
            )
        await _queue_for_graph(connection, changed)


@activity.defn(name=DELETE_OLD_RECORDS_ACTIVITY)
async def delete_old_records() -> None:
    """Delete records of images nothing has tried to scan for longer than any activity asks about, up to a limit."""
    expired = (
        sa.select(image_scans.c.digest)
        .where(image_scans.c.last_attempted_at < datetime.now(UTC) - timedelta(hours=MAX_SCAN_AGE_HOURS))
        .limit(_MAX_DELETED)
        # Wait for no other scan: one that holds a record is replacing or deleting it.
        .with_for_update(skip_locked=True)
    )
    async with database_transaction() as connection:
        deleted = await connection.scalars(
            sa.delete(image_scans).where(image_scans.c.digest.in_(expired)).returning(image_scans.c.digest)
        )
        await _queue_for_graph(connection, deleted.all())


async def _queue_for_graph(connection: AsyncConnection, digests: Sequence[str]) -> None:
    """Have graph sync read these records again, once this transaction is committed."""
    await enqueue_graph_sync(connection, "trivy", "image_scans", digests)


def _iso(time: datetime | None) -> str | None:
    if time is None:
        return None
    # PostgreSQL gives the time zone. SQLite, in the tests, has none and keeps UTC.
    return (time if time.tzinfo else time.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


async def read_scans(digests: Sequence[str] | None) -> list[dict[str, Any]]:
    """The records of these images, or of all, as :data:`seizu_trivy_worker_plugin.graph.IMAGE_SCANS` has them."""
    columns = image_scans.c
    query = sa.select(
        columns.digest,
        columns.image,
        columns.requested_platform,
        columns.status,
        columns.reason,
        columns.last_attempted_at,
        columns.vulnerabilities,
        columns.scanned_at,
        columns.full_scanned_at,
    )
    if digests is not None:
        query = query.where(columns.digest.in_(digests))
    async with database_transaction() as connection:
        rows = (await connection.execute(query)).all()
    return [
        {
            "digest": row.digest,
            "image": row.image,
            "requested_platform": row.requested_platform,
            "status": row.status,
            # A version without this column can have recorded the scan that completed.
            "reason": None if row.status == IMAGE_COMPLETED else row.reason,
            "last_attempted_at": _iso(row.last_attempted_at),
            "scanned_at": _iso(row.scanned_at),
            "full_scanned_at": _iso(row.full_scanned_at),
            **_counts(row.vulnerabilities if row.scanned_at else None),
        }
        for row in rows
    ]


def _counts(vulnerabilities: dict[str, int] | None) -> dict[str, int | None]:
    """The number of each severity: 0 if a scan found none, None without a completed scan."""
    if vulnerabilities is None:
        return dict.fromkeys(_SEVERITIES)
    found = {severity.lower(): count for severity, count in vulnerabilities.items()}
    return {severity: found.get(severity, 0) for severity in _SEVERITIES}


ACTIVITIES: list[Callable[..., Any]] = [find_recent_scans, record_scan, record_attempt, delete_old_records]
