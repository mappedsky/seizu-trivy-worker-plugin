"""The last completed scan of each image, in Seizu's database.

These activities run in Seizu's Temporal worker, which has the database. The Trivy
worker has no access to it.

A scan is recorded under the image's digest, as its report is. Failed and refused
images are not recorded, so the next run tries them again.
"""

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import sqlalchemy as sa
from reporting.workflow_plugins import database_transaction
from sqlalchemy.dialects.postgresql import insert
from temporalio import activity

from seizu_trivy_worker_plugin.payloads import (
    DELETE_OLD_RECORDS_ACTIVITY,
    FIND_RECENT_SCANS_ACTIVITY,
    IMAGE_SKIPPED,
    MAX_SCAN_AGE_HOURS,
    RECORD_SCAN_ACTIVITY,
    TrivyImageScanResult,
    TrivyRecentScansInput,
    TrivyRecentScansResult,
)

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
# Records deleted at once. The next scan deletes more.
_MAX_DELETED = 5000

# Matches the revisions in ``migrations``.
image_scans = sa.Table(
    "plugin_trivy__image_scans",
    sa.MetaData(),
    sa.Column("digest", sa.String(71), primary_key=True),
    sa.Column("image", sa.Text, nullable=False),
    sa.Column("report", sa.Text, nullable=False),
    sa.Column("vulnerabilities", sa.JSON, nullable=False),
    sa.Column("duration_seconds", sa.Float, nullable=False),
    sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
    # The last scan that read the image itself and saved its SBOM. None if there is no record of one.
    sa.Column("full_scanned_at", sa.DateTime(timezone=True), nullable=True),
)


def _digest(image: str) -> str | None:
    """The digest ``image`` is named by. None for a tag, which can move to another image."""
    digest = image.rpartition("@")[2]
    return digest if _DIGEST_RE.fullmatch(digest) else None


def _within(column: sa.Column[Any], now: datetime, seconds: int) -> sa.ColumnElement[bool]:
    """Whether ``column`` is less than ``seconds`` old. Never for 0, also for a scan recorded after ``now``."""
    return column > now - timedelta(seconds=seconds) if seconds else sa.false()


@activity.defn(name=FIND_RECENT_SCANS_ACTIVITY)
async def find_recent_scans(request: TrivyRecentScansInput) -> TrivyRecentScansResult:
    """Which images to skip, with their last scan's findings, and which to scan from their SBOM.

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
    """Record a completed scan, by when it completed: ``scanned_at``, not when this runs.

    An older scan that is recorded late changes neither the findings nor the times of a newer one.
    """
    # As the workflow set it. Not compared with this clock: every attempt must record the same time.
    scanned_at = datetime.fromisoformat(result.scanned_at)
    insertion = insert(image_scans).values(
        digest=result.digest,
        image=result.image,
        report=result.report,
        vulnerabilities=result.vulnerabilities,
        duration_seconds=result.duration_seconds,
        scanned_at=scanned_at,
        full_scanned_at=scanned_at if result.sbom_saved and not result.from_sbom else None,
    )
    old, new = image_scans.c, insertion.excluded
    is_newer = new.scanned_at >= old.scanned_at
    values: dict[str, sa.ColumnElement[Any]] = {
        name: sa.case((is_newer, new[name]), else_=old[name])
        for name in ("image", "report", "vulnerabilities", "duration_seconds", "scanned_at")
    }
    # On its own: the older of two overlapping scans can be the only full one.
    is_newer_full = sa.or_(old.full_scanned_at.is_(None), new.full_scanned_at > old.full_scanned_at)
    values["full_scanned_at"] = sa.case((is_newer_full, new.full_scanned_at), else_=old.full_scanned_at)
    async with database_transaction() as connection:
        await connection.execute(insertion.on_conflict_do_update(index_elements=[old.digest], set_=values))


@activity.defn(name=DELETE_OLD_RECORDS_ACTIVITY)
async def delete_old_records() -> None:
    """Delete records too old for any activity to use, up to a limit."""
    expired = (
        sa.select(image_scans.c.digest)
        .where(image_scans.c.scanned_at < datetime.now(UTC) - timedelta(hours=MAX_SCAN_AGE_HOURS))
        .limit(_MAX_DELETED)
        # Wait for no other scan: one that holds a record is replacing or deleting it.
        .with_for_update(skip_locked=True)
    )
    async with database_transaction() as connection:
        await connection.execute(sa.delete(image_scans).where(image_scans.c.digest.in_(expired)))


ACTIVITIES: list[Callable[..., Any]] = [find_recent_scans, record_scan, delete_old_records]
