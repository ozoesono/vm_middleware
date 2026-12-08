# Tenable Orchestrator

Tenable Orchestrator imports findings from Tenable One Inventory into PostgreSQL and
uses asset tags to group them by service and portfolio. By default, a finding's
[risk score](config/scoring.yaml) combines Tenable VPR with asset criticality. Its
risk rating sets the [remediation deadline](config/sla_policy.yaml). You can export
findings as CSV or route them to the responsible team's Jira project. Jira delivery
is off by default.

## First run with Docker

Run the commands from the directory containing `docker-compose.yaml` on the Docker
host. On a new checkout, copy [.env.example](.env.example) to `.env` and set
`TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY` to a pair with read access to
Exposure Management.

To run against a single portfolio, set `tenable.tag_filter` to its tag, for
example `["Portfolio-Business-Growth"]`, in [config/tenable.yaml](config/tenable.yaml).
The default `null` fetches findings across your Tenable scope.

Sign in to Docker Hardened Images and start the worker. The image uses Python 3.14
on Debian 13 and runs as UID 65532.

```bash
docker login dhi.io
docker compose up -d --build worker
docker compose ps -a
```

Look for healthy PostgreSQL and Redis containers and a running worker. The
one-off `migrate` service exits with code 0 after applying the schema. If it
fails, check `docker compose logs migrate`. Once the worker is up, submit a run.

```bash
docker compose exec worker python -m celery -A src.celery_app:celery_app call src.tasks.run_pipeline_task
docker compose logs -f worker
```

Tagged runs and estate-wide runs with asset exclusions log `asset_prefilter_complete`
before fetching findings, then `batch_committed` for each completed asset batch.
Estate-wide runs without asset exclusions log `page_committed`. The run summary shows the final status and how many
findings came in. A clean run ends with `Status: SUCCESS`. Press `Ctrl+C` to leave the logs.

To start a fresh run for one team, pass its exact Tenable asset tag.

```bash
docker compose exec worker python -m celery -A src.celery_app:celery_app call src.tasks.run_pipeline_task --kwargs '{"tag":"Owner-Team-Platform","start_fresh":true}'
```

The tag overrides the configured filter for this run only. To include assets
matching any of several tags, pass a list such as `"tag":["Service-GSCIP","Service-Altana"]`.

If Tenable returns `401`, check the key pair in this checkout's `.env`. After changing
the keys, run `docker compose up -d --no-deps --force-recreate worker`. The pipeline
resumes an incomplete run if the tags and exclusion policy still match. If its
checkpoint advanced past failed pages, append `--kwargs '{"start_fresh":true}'`
to the Celery call to start at offset zero.

Start the scheduler with `docker compose up -d beat` when you want daily runs.
The default is 06:00 UTC. Beat also schedules Jira delivery, NVD backfill and
housekeeping. Change the timing in [config/schedule.yaml](config/schedule.yaml).
To stop the stack and keep the PostgreSQL data, run `docker compose down`.

## Deploy configuration changes

Docker copies the checkout's `config` directory into the image at build time.
After editing rules or team settings, build the worker from that checkout and
check the rules in the new image.

```bash
docker compose build worker
docker compose run --rm --no-deps worker python /srv/scripts/exclusions.py validate
```

Exclusions are optional. If you use them, check that validation lists your
expected rule IDs as active. Once the worker is idle, replace it with
`docker compose up -d --no-deps --force-recreate worker`. If Beat is running,
update it with `docker compose up -d --build --no-deps beat`.

## Reports and exclusions

Write the findings report to a CSV and copy it to the Docker host. Add `--source WAS`
to export only Web Application Scanning findings. Use `--list` for the report names.

```bash
docker compose exec worker python scripts/generate_report.py --report findings --out /tmp/findings.csv
docker compose cp worker:/tmp/findings.csv ./findings.csv
```

To check how many Service-LITE assets the worker would skip, preview the current
Tenable inventory. This reads asset metadata without fetching findings or writing to PostgreSQL.

```bash
docker compose exec worker python /srv/scripts/exclusions.py preview-assets --tag 'Service-LITE'
```

The default [container exclusion](config/exclusions.yaml) removes matching asset IDs before
the worker requests findings. This includes `GENERAL` assets whose Cloud Resource Type
identifies a container image. The preview shows how many such assets it identified and
how many general assets lacked a resource type. A missing type alone leaves the asset
eligible.

The same selection runs across the inventory for an untagged run with active asset-only
rules. Previously stored findings on a skipped asset keep their last observed state.
Use `--include-excluded` to see them in a findings export. Rules that rely on finding
details or enriched ownership still run later. An interrupted run with an older,
unfiltered checkpoint starts fresh when asset exclusions are active.

## Development

Use Python 3.10 or newer for local development. `make install` creates the virtual
environment and `make test` runs the suite. To include PostgreSQL integration tests,
point `VM_JIRA_TEST_DATABASE_URL` at a disposable test database.

To try the pipeline with the bundled fixtures, use a local development database.
Migrate it before loading the sample findings.

```bash
docker compose up -d --wait postgres
make db-migrate
make run-pipeline-mock
```
