"""The last scan of each image, and how the last attempt ended, as Seizu's graph sync copies it into the graph.

The web service loads this module, so what reads the database is imported when used.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from reporting.workflow_plugins import GraphSyncDataset, GraphSyncLink


async def _read(digests: Sequence[str] | None) -> Sequence[Mapping[str, Any]]:
    from seizu_trivy_worker_plugin.records import read_scans

    return await read_scans(digests)


IMAGE_SCANS = GraphSyncDataset(
    name="image_scans",
    title="Image scans",
    description="How the last Trivy scan of each container image ended, and what its last completed one found.",
    label="SeizuTrivyImageScan",
    key="digest",
    properties=(
        "digest",
        "image",
        "requested_platform",
        "status",
        "reason",
        "last_attempted_at",
        "scanned_at",
        "full_scanned_at",
        "critical",
        "high",
        "medium",
        "low",
        "unknown",
    ),
    synced=(
        "Image digest, and the registry, repository and tag or digest of the last attempt to scan it",
        "The platform that attempt asked for, such as linux/arm64",
        "Whether that attempt completed, failed or was refused, and when",
        "Why it failed or was refused, as one of a fixed list of codes, such as registry_not_allowed",
        "When a scan last completed, and when a full one did",
        "How many vulnerabilities the last completed scan found, by severity",
        "Links to the images with that digest, from any source in the ontology",
    ),
    never_synced=(
        "Where reports and SBOMs are kept",
        "Which vulnerabilities were found: cartography's trivy module loads those",
        "The error message of a scan that failed or was refused, which the workflow's result has",
        "Failed and refused images whose digest is not known, and earlier scans",
        "The workflow that scanned the image, and how long it took",
    ),
    read=_read,
    links=(GraphSyncLink("SEIZU_SCANNED", "digest", "Image", "_ont_digest"),),
)
