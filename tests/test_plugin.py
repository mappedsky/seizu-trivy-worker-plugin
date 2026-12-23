import importlib.metadata
import importlib.resources
import os
import subprocess
import sys

import pytest
from pydantic import TypeAdapter
from reporting.temporal_workflows import plugin_loader
from temporalio.workflow import _Definition

from seizu_trivy_worker_plugin import payloads
from seizu_trivy_worker_plugin.plugin import PLUGIN


def definition_name(workflow: type) -> str | None:
    definition = _Definition.from_class(workflow)
    return definition.name if definition is not None else None


def test_seizu_loads_the_installed_plugin() -> None:
    plugin_loader.workflow_plugins.cache_clear()
    try:
        assert plugin_loader.workflow_plugins() == (PLUGIN,)
        names = [definition_name(workflow) for workflow in plugin_loader.plugin_temporal_workflows()]
    finally:
        plugin_loader.workflow_plugins.cache_clear()
    # Durable: running scans and stored workflows refer to them.
    assert names == ["trivy_image_scan", "trivy_image_scan_batch"]


def test_the_activities_are_registered_under_the_names_the_workflow_calls() -> None:
    names = [getattr(fn, "__temporal_activity_definition").name for fn in PLUGIN.temporal_activities()]  # noqa: B009
    assert names == [
        payloads.FIND_RECENT_SCANS_ACTIVITY,
        payloads.RECORD_SCAN_ACTIVITY,
        payloads.RECORD_ATTEMPT_ACTIVITY,
        payloads.DELETE_OLD_RECORDS_ACTIVITY,
    ]


def test_the_migrations_package_is_installed() -> None:
    assert PLUGIN.database_migrations is not None
    package = importlib.resources.files(PLUGIN.database_migrations)
    assert all((package / name).is_file() for name in ("0001_image_scans.py", "0002_last_attempts.py"))


def test_durable_names() -> None:
    assert payloads.SCAN_IMAGE_ACTIVITY == "scan_container_image"
    assert payloads.FIND_RECENT_SCANS_ACTIVITY == "trivy_find_recent_scans"
    assert payloads.RECORD_SCAN_ACTIVITY == "trivy_record_scan"
    assert payloads.RECORD_ATTEMPT_ACTIVITY == "trivy_record_attempt"
    assert payloads.TrivyScanInput(scheduled_query_id="").activity_task_queue == "seizu-trivy"


def test_the_spec_takes_rows_and_describes_its_output() -> None:
    (spec,) = PLUGIN.workflows
    assert spec.name == "trivy_image_scan"
    assert spec.requires_rows is True
    assert TypeAdapter(spec.output_type).json_schema()["type"] == "object"


@pytest.mark.parametrize("status", ["completed", "completed_with_errors"])
def test_a_partial_failure_is_reported_as_one(status: str) -> None:
    (spec,) = PLUGIN.workflows
    assert spec.summary_status(payloads.TrivyScanResult(status=status)) == status


@pytest.mark.parametrize("module", ["payloads", "workflows"])
def test_shared_and_workflow_modules_do_not_import_seizu(module: str) -> None:
    """The worker image has no Seizu, and Temporal's sandbox must not load it."""
    code = f"import sys, seizu_trivy_worker_plugin.{module}; sys.exit('reporting' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0  # noqa: S603


def test_the_package_does_not_require_seizu() -> None:
    requires = importlib.metadata.requires("seizu-trivy-worker-plugin") or []
    assert not [name for name in requires if name.startswith("seizu")]


def test_the_graph_names_are_the_documented_ones() -> None:
    """Durable: nothing removes nodes under an old name, and operators grant these by name."""
    (dataset,) = PLUGIN.graph_sync_datasets
    assert (dataset.name, dataset.label, dataset.key) == ("image_scans", "SeizuTrivyImageScan", "digest")
    assert [(link.relationship, link.label, link.label_property) for link in dataset.links] == [
        ("SEIZU_SCANNED", "Image", "_ont_digest")
    ]


def test_declaring_the_dataset_does_not_load_the_database_code() -> None:
    code = "import sys, seizu_trivy_worker_plugin.plugin; sys.exit('seizu_trivy_worker_plugin.records' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False, env=_with_seizu()).returncode == 0  # noqa: S603


def _with_seizu() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": ".seizu"}
