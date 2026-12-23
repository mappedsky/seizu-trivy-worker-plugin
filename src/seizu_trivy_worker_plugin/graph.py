"""The last scan of each image, as Seizu's graph sync copies it into the graph.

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
    description="The last completed Trivy scan of each container image, linked to the image.",
    label="SeizuTrivyImageScan",
    key="digest",
    properties=(
        "digest",
        "image",
        "scanned_at",
        "full_scanned_at",
        "critical",
        "high",
        "medium",
        "low",
        "unknown",
    ),
    synced=(
        "Image digest, and the registry, repository and tag or digest it was last scanned by",
        "When it was last scanned, and when it was last scanned in full",
        "How many vulnerabilities the last scan found, by severity",
        "Links to the images with that digest, from any source in the ontology",
    ),
    never_synced=(
        "Where reports and SBOMs are kept",
        "Which vulnerabilities were found: cartography's trivy module loads those",
        "Failed and refused scans, and earlier scans",
        "The workflow that scanned the image, and how long it took",
    ),
    read=_read,
    links=(GraphSyncLink("SEIZU_SCANNED", "digest", "Image", "_ont_digest"),),
)
