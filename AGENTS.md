# Agent Guidelines

A Seizu workflow plugin that adds the `trivy_image_scan` activity. Trivy runs in the
image built by mappedsky/seizu-trivy-worker, which installs this package for the
payloads they share.

## Layout

Under `src/seizu_trivy_worker_plugin/`:

| Path | Used by | What it is |
|---|---|---|
| `payloads.py` | Seizu and the worker | Workflow and activity payloads |
| `plugin.py` | Seizu | The `WorkflowPlugin` it loads |
| `config.py`, `settings.py` | Seizu | The form, save-time checks, workflow input, and settings |
| `records.py`, `migrations/` | Seizu's Temporal worker | The last scan and attempt of each image: activities, and the table's Alembic revisions |
| `graph.py` | Seizu | What graph sync may copy into the graph from the records |
| `workflows.py` | Seizu's Temporal worker | The Temporal workflows: the scan, and one batch of it |

`SEIZU_REF` is the Seizu commit whose `reporting.workflow_plugins` the tests and
mypy read.

## Rules

- **The form and the payload never name** a registry's credentials, where reports go,
  a Trivy option, a path or an environment variable. Workflow authors are not the
  operator. Which registries may be scanned and where reports go are the worker's
  settings, because the worker sends its credentials there.
- **An image is only a string here.** The worker decides whether it may be scanned;
  don't add a check here that looks like the enforcement.
- **`payloads.py` uses the standard library only** and imports nothing from Seizu.
- **This package does not know Trivy's version.** The worker builds the command, so
  Trivy is upgraded there alone.
- **Durable names.** The workflow types `trivy_image_scan` and `trivy_image_scan_batch`,
  the activities `scan_container_image`, `authorize_container_images`, `resolve_container_images`, `trivy_find_recent_scans`,
  `trivy_record_scan`, `trivy_record_attempt` and `trivy_delete_old_records`,
  and payload fields appear in running workflows and stored
  definitions. Add; never rename. A field that an older worker must not ignore needs a
  new activity name (see `payloads.py`).
- **A running scan is replayed by the code that replaces this one.** Once a version is
  released, put any change to what a workflow schedules, its order or its child workflow ids
  behind `workflow.patched`. Changes before `0.1.0` needed none.
- **Never report an earlier scan's findings before the Trivy worker allows the image.** Records
  match by digest alone, in every registry. An image it does not answer for is scanned.
- **Records only save work.** A scan goes on without the database, and after one failure the rest
  of the batch does not wait for it. A record moves forward only, by when a scan completed, not
  when it was recorded. Records are under the image's digest. A tag is skipped only by the digest the worker says it
  stands for now.
- **Everything goes by one platform's digest.** The worker resolves names to it, and results
  keep the name that was asked for. A digest with a completed scan is not resolved again, so a rescan
  from an SBOM needs no registry. A lookup that breaks is a failure, never a refusal.
- **`platforms` is parallel to `images`,** and `failed_platforms` to `failed`: always change both, through
  `_targets` and `_split`.
- **`status` never decides what is skipped:** only `scanned_at` does, which a failed or refused
  attempt must not change. Attempts are ordered by the workflow's clock, scans by when they
  completed on the Trivy worker's.
- **A scan from an SBOM never puts off the next full one:** only a full scan
  whose SBOM was saved moves `full_scanned_at`. Whether it is still usable is for the worker to
  find out.
- **Never edit a released revision** in `migrations/`; add one that only adds to the schema.
  Table names start with `plugin_trivy__`, which Seizu checks.
- **Every write to a record calls `_queue_for_graph` in its transaction.** What is copied is in
  `IMAGE_SCANS`, whose `synced` text an admin agrees to: state every property there. Never add
  where reports are kept or a scan's error message, which can name internal hosts. Its names are
  durable. An admin who enabled the dataset is not asked again, so Seizu's upgrade notes must
  name each property a release adds.
- **`ScanReason` says why, as a code.** The worker sets it where the error happens, never from its text.
  Only known values are stored: `known_reason` drops the rest.
- **No limit on the number of images.** Every image is accounted for in its batch and in
  the totals; only the list in the result may be cut, to fit a payload. The scan keeps
  nothing else for each finished image, and continues as a new run between batches when
  Temporal suggests it, so what it carries must fit a payload too (`next_input`).
- **`workflows.py` runs in Temporal's sandbox:** deterministic, no I/O, no
  `reporting` import. `__init__.py` imports nothing.
- **Import only `reporting.workflow_plugins` from Seizu**, and never list `seizu`
  as a dependency.
- **Workflows** start from `permissions: {}`, grant per job, and check out with
  `persist-credentials: false`. `zizmor` and `actionlint` run in pre-commit.

## Commands

```bash
make test       # pytest, against a local Temporal server
make lint       # pre-commit on every file, including mypy
```

`SEIZU_SRC=../seizu make …` reads the plugin API from a local checkout. After
editing `pyproject.toml`, run `uv lock` and commit both files together.
