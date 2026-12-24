from typing import Any

import pytest
from reporting.workflow_plugins import WorkflowConfigError, WorkflowInputContext

from seizu_trivy_worker_plugin import config, settings

_SETTINGS = (
    "TRIVY_TASK_QUEUE",
    "TRIVY_SCAN_TIMEOUT_SECONDS",
    "TRIVY_QUEUE_WAIT_SECONDS",
    "TRIVY_SCAN_RETRY_ATTEMPTS",
    "TRIVY_PARALLEL_SCANS",
    "TRIVY_RESCAN_AFTER_HOURS",
    "TRIVY_FULL_SCAN_AFTER_HOURS",
)


@pytest.fixture(autouse=True)
def _default_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _SETTINGS:
        monkeypatch.delenv(name, raising=False)


def _context(rows: list[dict[str, Any]], **action_config: Any) -> WorkflowInputContext:
    return WorkflowInputContext(
        scheduled_query_id="sq-1",
        creator_user_id="u-1",
        rows=rows,
        chat_timeout_seconds=60,
        action_config=action_config,
    )


def test_images_are_scanned_once_in_row_order() -> None:
    images = ["ghcr.io/acme/b:1", " ghcr.io/acme/a:1 ", "ghcr.io/acme/b:1"]
    built = config.build_input(_context([{"image": image, "other": 1} for image in images]))
    assert (built.images, built.platforms) == (["ghcr.io/acme/b:1", "ghcr.io/acme/a:1"], ["", ""])
    assert built.scheduled_query_id == "sq-1"


def test_each_platform_of_an_image_is_scanned_once() -> None:
    platforms = ["linux/amd64", " linux/arm64 ", "linux/amd64", None]
    built = config.build_input(_context([{"image": "app:1", "platform": platform} for platform in platforms]))
    assert (built.images, built.platforms) == (["app:1"] * 3, ["linux/amd64", "linux/arm64", ""])


@pytest.mark.parametrize("platform", [["linux/amd64"], [], 0, False])
def test_a_platform_that_is_not_text_is_named(platform: object) -> None:
    with pytest.raises(WorkflowConfigError, match="row 1 has a 'platform'"):
        config.build_input(_context([{"image": "app:1", "platform": platform}]))


@pytest.mark.parametrize("row", [{}, {"image": None}, {"image": ""}, {"image": "  "}, {"image": ["a"]}])
def test_a_row_without_an_image_is_named(row: dict[str, Any]) -> None:
    with pytest.raises(WorkflowConfigError, match="row 2 has no 'image'"):
        config.build_input(_context([{"image": "ghcr.io/acme/a:1"}, row]))


def test_no_usable_rows_is_an_error_rather_than_an_empty_scan() -> None:
    # Seizu drops rows that lack the attribute it was told to read.
    with pytest.raises(WorkflowConfigError, match="no rows to scan"):
        config.build_input(_context([]))


def test_settings_reach_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in zip(_SETTINGS, ("scans", "60", "70", "3", "4", "5", "6"), strict=True):
        monkeypatch.setenv(name, value)
    built = config.build_input(_context([{"image": "ghcr.io/acme/a:1"}]))
    assert (
        built.activity_task_queue,
        built.scan_timeout_seconds,
        built.queue_wait_seconds,
        built.retry_attempts,
        built.parallel_scans,
        built.rescan_after_seconds,
        built.full_scan_after_seconds,
    ) == ("scans", 60, 70, 3, 4, 5 * 3600, 6 * 3600)


def test_the_activitys_timeout_overrides_the_setting() -> None:
    built = config.build_input(_context([{"image": "ghcr.io/acme/a:1"}], timeout_minutes=2))
    assert built.scan_timeout_seconds == 120


@pytest.mark.parametrize("value", ["5", True, 0, 1441])
def test_an_invalid_timeout_is_refused_on_save_and_on_run(value: Any) -> None:
    assert config.validate_config({"timeout_minutes": value})
    with pytest.raises(WorkflowConfigError):
        config.build_input(_context([{"image": "ghcr.io/acme/a:1"}], timeout_minutes=value))


def test_the_form_offers_no_registry_credential_or_location() -> None:
    assert [field.name for field in config.config_fields()] == [
        "timeout_minutes",
        "rescan_after_hours",
        "full_scan_after_hours",
    ]


@pytest.mark.parametrize("name", _SETTINGS[1:-2])
@pytest.mark.parametrize("value", ["0", "-1", "ten"])
def test_an_invalid_setting_stops_startup(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        settings.validate()


def test_the_forms_default_timeout_is_one_it_accepts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRIVY_SCAN_TIMEOUT_SECONDS", str(25 * 60 * 60))
    field = config.config_fields()[0]
    assert config.validate_config({"timeout_minutes": field.default}) is None


_AGES = [("rescan_after_hours", 20), ("full_scan_after_hours", 160)]


@pytest.mark.parametrize(("name", "default"), _AGES)
def test_the_activity_chooses_when_to_scan_again(name: str, default: int) -> None:
    for value, hours in [(None, default), (0, 0), (1.5, 1.5), (168, 168)]:
        built = config.build_input(_context([{"image": "ghcr.io/acme/a:1"}], **{name: value}))
        assert getattr(built, name.replace("hours", "seconds")) == hours * 3600


@pytest.mark.parametrize("name", [name for name, _ in _AGES])
@pytest.mark.parametrize("value", ["5", True, -1, 8761])
def test_an_invalid_age_is_refused(name: str, value: Any) -> None:
    assert name in (config.validate_config({name: value}) or "")


@pytest.mark.parametrize("name", ["TRIVY_RESCAN_AFTER_HOURS", "TRIVY_FULL_SCAN_AFTER_HOURS"])
@pytest.mark.parametrize(("value", "valid"), [("0", True), ("8760", True), ("-1", False), ("8761", False)])
def test_an_age_setting_may_be_zero(monkeypatch: pytest.MonkeyPatch, name: str, value: str, valid: bool) -> None:
    monkeypatch.setenv(name, value)
    if valid:
        settings.validate()
    else:
        with pytest.raises(ValueError, match=name):
            settings.validate()
