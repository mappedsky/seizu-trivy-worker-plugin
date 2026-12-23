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
    FIND_RECENT_SCANS_ACTIVITY,
    IMAGE_SKIPPED,
    MAX_SCAN_AGE_HOURS,
    RECORD_SCAN_ACTIVITY,
    TrivyImageScanResult,
    TrivyRecentScansInput,
    TrivyRecentScansResult,
)

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")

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
    # The last scan that read the image itself. None if its record was deleted since.
    sa.Column("full_scanned_at", sa.DateTime(timezone=True), nullable=True),
)


def _digest(image: str) -> str | None:
    """The digest ``image`` is named by. None for a tag, which can move to another image."""
    digest = image.rpartition("@")[2]
    return digest if _DIGEST_RE.fullmatch(digest) else None


@activity.defn(name=FIND_RECENT_SCANS_ACTIVITY)
async def find_recent_scans(request: TrivyRecentScansInput) -> TrivyRecentScansResult:
    """Which images to skip, with their last scan's findings, and which to scan from their SBOM."""
    digests = {image: digest for image in request.images if (digest := _digest(image))}
    if not digests:
        return TrivyRecentScansResult()
    now = datetime.now(UTC)
    recent = image_scans.c.scanned_at > now - timedelta(seconds=request.max_age_seconds)
    has_sbom = image_scans.c.full_scanned_at > now - timedelta(seconds=request.max_sbom_age_seconds)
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
    """Record a completed scan, and drop records too old for any activity to use."""
    now = datetime.now(UTC)
    values = {
        "image": result.image,
        "report": result.report,
        "vulnerabilities": result.vulnerabilities,
        "duration_seconds": result.duration_seconds,
        "scanned_at": now,
    }
    if not result.from_sbom:
        values["full_scanned_at"] = now
    async with database_transaction() as connection:
        await connection.execute(
            insert(image_scans)
            .values(digest=result.digest, **values)
            .on_conflict_do_update(index_elements=[image_scans.c.digest], set_=values)
        )
        await connection.execute(
            sa.delete(image_scans).where(image_scans.c.scanned_at < now - timedelta(hours=MAX_SCAN_AGE_HOURS))
        )


ACTIVITIES: list[Callable[..., Any]] = [find_recent_scans, record_scan]
