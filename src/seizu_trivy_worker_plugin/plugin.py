"""The workflow plugin Seizu loads."""

from collections.abc import Callable
from typing import Any

from reporting.workflow_plugins import (
    STATUS_COMPLETED,
    STATUS_COMPLETED_WITH_ERRORS,
    WorkflowPlugin,
    WorkflowSpec,
)

from seizu_trivy_worker_plugin import config, payloads, settings
from seizu_trivy_worker_plugin.graph import IMAGE_SCANS


def _summary(value: payloads.TrivyScanResult) -> str:
    return STATUS_COMPLETED if value.status == payloads.STATUS_COMPLETED else STATUS_COMPLETED_WITH_ERRORS


def _temporal_workflows() -> list[type]:
    from seizu_trivy_worker_plugin.workflows import WORKFLOWS

    return WORKFLOWS


def _temporal_activities() -> list[Callable[..., Any]]:
    from seizu_trivy_worker_plugin.records import ACTIVITIES

    return ACTIVITIES


settings.validate()

PLUGIN = WorkflowPlugin(
    name="trivy",
    api_version=1,
    workflows=[
        WorkflowSpec(
            name="trivy_image_scan",
            description=(
                "Scans the container images named by an earlier stage's rows for"
                " vulnerabilities, with Trivy on the dedicated Trivy worker. Each row"
                " needs an 'image', and may name its 'platform'; one scanned recently is"
                " skipped. Reports go to the location configured on the worker, where cartography's"
                " trivy module can read them."
            ),
            input_factory=config.build_input,
            config_fields=config.config_fields,
            config_validator=config.validate_config,
            output_type=payloads.TrivyScanResult,
            summarize_output=_summary,
        )
    ],
    temporal_workflows=_temporal_workflows,
    temporal_activities=_temporal_activities,
    database_migrations="seizu_trivy_worker_plugin.migrations",
    graph_sync_datasets=[IMAGE_SCANS],
)
