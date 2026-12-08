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

A tagged run logs `batch_committed` as it saves findings. Without a tag filter,
look for `page_committed`. The run summary shows the final status and how many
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

## Run with configuration from the image

By default, Compose mounts the host's `config` directory read-only. If the
worker gets `Permission denied` on that directory, you can use the configuration
from the image instead. Build from the checkout containing the configuration
you intend to deploy, including any local rules and team settings. The worker
and Beat run as UID 65532 in both modes.

On Linux, set `COMPOSE_FILE=docker-compose.yaml:compose.image-config.yaml` in
the Compose project's `.env`. Build and check the image before replacing an idle worker.

```bash
docker compose build worker
docker compose run --rm --no-deps worker python /srv/scripts/exclusions.py validate
docker compose up -d --no-deps --force-recreate worker
```

If Beat is already in use, update it with `docker compose up -d --build --no-deps beat`.
In image mode, rebuild and recreate the services after editing configuration.
The base exclusions file and the additional rules directory are both optional.
If you use exclusions, check that validation lists the rule IDs you expect.

## Reports and exclusions

Write the findings report to a CSV and copy it to the Docker host. Add `--source WAS`
to export only Web Application Scanning findings. Use `--list` for the report names.

```bash
docker compose exec worker python scripts/generate_report.py --report findings --out /tmp/findings.csv
docker compose cp worker:/tmp/findings.csv ./findings.csv
```

The default [exclusion rule](config/exclusions.yaml) filters new container findings
before storage. For matching findings already in the database, the middleware
keeps recording Tenable observations, omits them from active reports and pauses
Jira updates. Use `--include-excluded` to include those stored records in a findings
export. The [temporary exception example](config/exclusions.d/example.yaml) shows
how to give a rule an owner and an expiry date.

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
