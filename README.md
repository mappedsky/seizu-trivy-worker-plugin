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

- **Name images by the digest of one platform**, as above. A tag of a multi-platform
  image resolves to the digest of its index, which cartography does not match to an
  image, and Trivy scans only the `linux/amd64` one.
- Seizu passes at most `TEMPORAL_WORKFLOW_MAX_RESULT_ROWS` rows to the activity (200 by
  default) and at most `WORKFLOW_QUERY_MAX_ROWS` from the query. Raise both for more
  images.
- An image named by several rows is scanned once.
- A failed image is recorded and the others continue. Once all have had a turn, the
  failed ones are tried again. An image the worker refuses is not.
- If no worker answers, or the worker cannot save reports, the whole scan fails with the
  reason.

The activity's output counts every image and vulnerability, and lists images with their
own results, failed ones first. A list too long for one Temporal payload is cut, and
`images_omitted` says by how many. Their reports are saved all the same.

To load the results into the graph, run cartography's `trivy` module after the scan,
on the same location: [the worker's README](https://github.com/mappedsky/seizu-trivy-worker#where-reports-go)
has the details.

## Installing

Seizu's published image and package include this plugin. To run another version, build
an image on Seizu's and use it for both the web service and the Temporal worker:

```dockerfile
FROM ghcr.io/mappedsky/seizu:<version>
USER root
RUN uv pip install --system seizu-trivy-worker-plugin==0.1.0
USER seizu
```

It needs a Seizu with workflow plugin API 1. The plugin and the worker are versioned
separately: a new Trivy needs only a new worker.

## Settings

Set these on Seizu's web service and Temporal worker. The allowed registries, their
credentials and where reports go are set
[on the worker](https://github.com/mappedsky/seizu-trivy-worker#configuration) only.

| Variable | Default | What it controls |
|---|---|---|
| `TRIVY_TASK_QUEUE` | `seizu-trivy` | The Temporal task queue the Trivy worker polls. Set the same value on the worker |
| `TRIVY_SCAN_TIMEOUT_SECONDS` | `900` | Limit for one image, unless the activity sets its own |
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
