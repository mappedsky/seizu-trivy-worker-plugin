# seizu-trivy-worker-plugin

A [Seizu](https://github.com/mappedsky/seizu) workflow plugin that scans container
images for vulnerabilities with [Trivy](https://trivy.dev). It adds the
`trivy_image_scan` activity to Seizu's workflow editor. Trivy itself runs in a
separate container,
[seizu-trivy-worker](https://github.com/mappedsky/seizu-trivy-worker), which holds
the registry credentials and writes the reports.

```
Seizu web + Temporal worker                    seizu-trivy-worker
┌──────────────────────────────┐   Temporal   ┌──────────────────────────┐
│ this plugin: form, checks,   │ ───────────▶ │ checks the registry, runs│
│ workflow                     │  task queue  │ Trivy, saves the report  │
└──────────────────────────────┘              └──────────────────────────┘
```

## Using it

A workflow needs two stages: a `query` that returns images, then `trivy_image_scan`
with that query as its input. Each `details` map needs an `image`. For the images
cartography found in Amazon ECR:

```cypher
MATCH (tag:AWSECRRepositoryImage)-[:IMAGE]->(image:Image)
RETURN DISTINCT {image: tag.repo_uri + '@' + image.digest} AS details
```

- **An image can be named by a tag or a digest.** The worker first looks up which image that is
  now, and the scan, its report and its record go by that image's digest.
- **Of a multi-platform image, one platform is scanned:** the row's `platform`, such as
  `linux/arm64`, or the worker's default (`linux/amd64`) without one. An image that lacks the
  platform asked for is refused. This needs worker `0.77.0.2`; an older one refuses every
  multi-platform image.
- Seizu passes at most `TEMPORAL_WORKFLOW_MAX_RESULT_ROWS` rows to the activity (200 by
  default) and at most `WORKFLOW_QUERY_MAX_ROWS` from the query. Raise both for more
  images.
- An image named by several rows is scanned once for each platform they name.
- An image scanned within the last **Rescan after (hours)**, by any workflow, is skipped,
  and listed with the results of that scan. Set it a few hours below the time between runs:
  20, the default, suits a daily run. 0 scans every image.
- The Trivy worker is asked first whether it may still scan a skipped image, so it must be
  running even when every image is skipped. An image it refuses shows no earlier results.
- An image due again is scanned from the package list (SBOM) that its last full scan saved,
  without downloading it, until **Full scan after (hours)** has passed since that scan: 160
  by default, for a full scan each week. 0 scans every image in full. The worker scans in
  full anyway if it has no usable SBOM. This needs worker `0.77.0.1`; an older one always scans in
  full.
- Keep reports for longer than the time between scans. A skipped image gets no new report, and cartography
  drops the findings of one whose report is gone.
- A failed image is recorded and the others continue. Once all have had a turn, the
  failed ones are tried again. An image the worker refuses is not.
- If the database fails, the images of that batch are scanned and not recorded.
- If no worker answers, or the worker cannot save reports, the whole scan fails with the
  reason.

The activity's output counts every image and vulnerability, and lists images with their
own results, failed ones first. A list too long for one Temporal payload is cut, and
`images_omitted` says by how many. Their reports are saved all the same.

With Seizu's graph sync, an admin can enable the **Image scans** dataset, which adds a
`SeizuTrivyImageScan` node for each image: `digest` and `image`; how the last attempt to scan it
ended, as `status` (`completed`, `failed` or `refused`), `reason` and `last_attempted_at`; and of its last
completed scan, `scanned_at`, `full_scanned_at`, and the number of vulnerabilities as `critical`,
`high`, `medium`, `low` and `unknown`. An image never scanned successfully has none of the last
group. A failed or refused image is there only if its digest is known, which a tag's is not when
its registry is not allowed or did not answer. `image` is the name that was asked for, and `requested_platform` the platform asked for with it, if any. `SEIZU_SCANNED` links it to each `Image` whose `_ont_digest` is
its digest. A restricted graph user needs grants for these.

`reason`, here and in the activity's output, is one of:

| `reason` | `status` | Meaning |
|---|---|---|
| `registry_not_allowed` | `refused` | The image's registry is not in the worker's `TRIVY_ALLOWED_REGISTRIES` |
| `platform_not_available` | `refused` | The image has none for the platform asked for |
| `invalid_reference` | `refused` | The row's `image` or `platform` is malformed |
| `image_too_large`, `report_too_large` | `refused` | Over a size limit of the worker |
| `lookup_failed` | `failed` | The registry did not say which image the name stands for: it may not exist, need credentials or be unavailable |
| `timed_out` | `failed` | The scan took longer than its limit |
| `scan_failed` | `failed` | Anything else, which `error` in the output describes |

It is missing when a worker older than `0.77.0.2` refused the image.

To load the results into the graph, run cartography's `trivy` module after the scan,
on the same location: [the worker's README](https://github.com/mappedsky/seizu-trivy-worker#where-reports-go)
has the details.

## Installing

Seizu's published image and package include this plugin. To run another version, build
an image on Seizu's and use it for both the web service and the Temporal worker:

```dockerfile
FROM ghcr.io/mappedsky/seizu:<version>
USER root
RUN uv pip install --system seizu-trivy-worker-plugin==0.4.0
USER seizu
```

It needs a Seizu whose workflow plugin API has `GraphSyncDataset`: a release after 6.0.0. An older
one does not start with it.
Its Temporal worker creates the table `plugin_trivy__image_scans` in Seizu's database, for
the last scan of each image and how the last attempt ended. The Trivy worker has no access to it. The plugin and the worker are versioned
separately: a new Trivy needs only a new worker.

## Settings

Set these on Seizu's web service and Temporal worker. The allowed registries, their
credentials and where reports go are set
[on the worker](https://github.com/mappedsky/seizu-trivy-worker#configuration) only.

| Variable | Default | What it controls |
|---|---|---|
| `TRIVY_TASK_QUEUE` | `seizu-trivy` | The Temporal task queue the Trivy worker polls. Set the same value on the worker |
| `TRIVY_SCAN_TIMEOUT_SECONDS` | `900` | Limit for one image, unless the activity sets its own |
| `TRIVY_RESCAN_AFTER_HOURS` | `20` | How recent a scan must be to skip its image, unless the activity sets its own. `0` skips none |
| `TRIVY_FULL_SCAN_AFTER_HOURS` | `160` | How recent a full scan must be to scan an image from its SBOM, unless the activity sets its own. `0` scans every image in full |
| `TRIVY_PARALLEL_SCANS` | `1` | Scans one activity hands out at once. A worker runs one at a time, so set it to the number of workers |
| `TRIVY_QUEUE_WAIT_SECONDS` | `1800` | How long a scan waits for a free worker. The whole scan then fails, so keep it above the time other scans may hold every worker |
| `TRIVY_SCAN_RETRY_ATTEMPTS` | `3` | Attempts for one image. The second comes at least 30 seconds after all images had their first, and the wait grows after that. A refused image is never retried |

## Developing

```bash
make test       # unit tests, against a local Temporal server
make lint       # pre-commit on every file, including mypy
```

Tests read Seizu's plugin API from the commit in `SEIZU_REF`.
`SEIZU_SRC=../seizu make test` uses a local checkout.

To release, change the version in `pyproject.toml`, run `uv lock`, merge, and tag
`v<version>`. Then move the worker to it if `payloads.py` changed.
