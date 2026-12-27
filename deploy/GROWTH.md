# Stage 4 deployment

Stage 4 keeps the existing HTTPS collector contract and authoritative PostgreSQL event store. Intake validates records before acquiring the tenant lock, inserts a batch in one database statement, and reconciles retry outcomes in bulk. Each tenant's outstanding queue is bounded. Workers claim rows using `SKIP LOCKED` and commit alerts and queue progress together. Multiple intake or worker processes can share the same database. Native OIDC sessions use the shared PostgreSQL identity store. Use the same identity configuration on every API replica.

Set `OMNITRIX_DETECTION_WORKERS` to the number of detection workers per process, from 1 to 32. The default is 2. Set `OMNITRIX_DB_CONNECTIONS` to size the connection pool, from 4 to 256 and at least two greater than the worker count. The default is 16. Budget connections across all replicas. Workers rotate the starting tenant to reduce bias. Monitor the pending backlog, oldest unprocessed event, database saturation and external audit export lag before raising limits. Retry a timed-out or backpressured batch with its original IDs and evidence.

## Upgrade

Apply Stage 1 and 3 migrations and provision their roles using the [pilot guide](PILOT.md). Then apply Stage 4 as a maintenance database administrator with `BYPASSRLS` or equivalent privileges to backfill existing tenants.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/003_event_search.sql
```

Run this migration outside a transaction wrapper. The time, source, and actor indexes build concurrently. The keyword index backfills stored data, and that part of the migration holds the table write lock until the trigger and index data commit together. Schedule a maintenance window for the backfill on populated installations. If a concurrent index build is interrupted, inspect invalid indexes and repair them before retrying. The runtime checks that the new search table has forced row-level security. Backups include its rows and restore verification compares their fingerprints. Apply the [response playbook migration](RESPONSES.md) for the current release.

## Search and correlation

The Events tab searches the last 24 hours by normalized actor or message tokens, exact actor, and collector source. The API also accepts explicit RFC3339 `from` and `to` bounds for a range of up to seven days, and a cursor for the next page. Reuse the same time bounds and filters on subsequent pages.

Keyword indexes use the first 128 distinct PostgreSQL-normalized lexemes in lexeme sort order. All requested tokens must match. The keyword index uses tenant, token, and receipt time as its leading keys, and the search table applies tenant row-level security. Raw payloads are available through authorized evidence details and excluded from indexed search.

Open **Entity timeline** in an alert to inspect correlated identities or devices within 15 minutes before or after the alert's source event. The API returns up to 50 recent matches with alert links for investigation. It includes late arrivals and preserves each event and alert independently. Treat matching actors and times as evidence to review during an investigation.

## MSSP delegation

Add explicit grants to the existing server configuration. Use the subject from the authenticated issuer. A grant expires at its configured timestamp, and permission is recomputed on each request. Apply file updates to each instance and restart it to remove or change a grant immediately.

```json
{
  "delegations": [
    {
      "provider": "example-mssp",
      "subject": "immutable-oidc-subject",
      "tenant": "customer-a",
      "scopes": ["alerts:read", "events:read", "cases:read"],
      "expires_at": "2027-01-01T00:00:00Z"
    }
  ]
}
```

| Scope | Access |
| --- | --- |
| `alerts:read` | Alert queue. Alert detail and correlation also require `events:read`. |
| `events:read` | Normalized search and individual evidence. Alert links require `alerts:read`. |
| `cases:read` | Case queue, details, and notes. |
| `cases:write` | Update case dispositions and notes. Requires `cases:read`. Opening a case from an alert also requires `alerts:read`. |

A subject can have separate grants for multiple customer tenants. Direct membership and delegation cannot overlap on the same subject and tenant. Grant holders select one authorized workspace at a time. Audit entries include the provider, subject, tenant, and authorized route. Case changes retain the delegated actor in their mutation audit entry.

## Workload qualification

Use a migrated disposable database and set the restricted test database connection string before running the Growth workload.

```sh
OMNITRIX_RUN_LOAD=stage4 go test -count=1 -v -run '^TestPilotLoad$' ./cmd/omnitrix
```

This profile submits 100-record batches at 500 events/s for one minute and 1,500 events/s for two minutes, with two detection workers, 20 concurrent reader sessions, and a 10% detection rule match rate. Readers exercise the alert queue, case details, and indexed event search. Qualify storage usage, database replica behavior, and external archival throughput separately with the intended deployment and telemetry mix.

### Concurrent analyst and recovery qualification

Apply all migrations to a **disposable** PostgreSQL database. Use the restricted application role for the test DSN. Keep fsync and synchronous commit enabled. Leave sufficient disk space for the events, search indexes, WAL and test data. Each run creates a new synthetic workspace. The test leaves the database intact for independent reconciliation.

```sh
OMNITRIX_RUN_LOAD=mixed-smoke go test -count=1 -timeout=16m -v -run '^TestPilotLoad$' ./cmd/omnitrix
OMNITRIX_RUN_LOAD=mixed go test -count=1 -timeout=16m -v -run '^TestPilotLoad$' ./cmd/omnitrix
```

The full mixed profile follows the Stage 4 rates above. It uses a loopback HTTP server with the application router, a 16-connection pool, two detection workers and the behavior worker. It cycles through 2,000 synthetic identity IDs. The failed sign-in rule is elevated to high severity in memory for the test. Twenty reader identities request the newest alert queue, case details and a source-filtered keyword search once a second. Another analyst opens an alert as a case, investigates, confirms it, then reloads the case every two seconds. One seed event, alert and case establish the initial read targets and are excluded from workload totals.

The test resends every twentieth 100-record batch with identical payloads. It stops the worker goroutines while the first 1,500 burst events are acknowledged, then starts replacement workers against the same database. It checks receipt status, queue drain, event IDs, rule and version correspondence, counts, p95 detection latency and HTTP workflow latency. The smoke variant uses six seconds steady and fifteen seconds burst. The pilot profile (`OMNITRIX_RUN_LOAD=1`) uses a separate ten-minute burst and needs the explicit Go timeout.

Run these separately from competing benchmarks. A local result does not establish capacity for external gateways, live connector mixes, enterprise retention windows, ranked queue filters, long-running multi-day UEBA baselines or a database host failure. Repeat with production-sized fixtures and representative rules on the intended hardware.

### Upgrading event lookups

Before deploying the new binary, back up the database, allow for WAL and index space and apply [migration 053](../db/053_event_lookups.sql) followed by [migration 054](../db/054_consolidate_event_indexes.sql) as the maintenance administrator with psql and ON_ERROR_STOP enabled. Do not wrap the file in one transaction. A short schema lock installs the projection trigger. The migration backfills up to 2,000 rows per transaction, then builds indexes concurrently. Monitor WAL, replica lag and disk use. A failed concurrent index build may leave an invalid index. Repair it before retrying the migration. Run `omnitrix check` with the deployment configuration before switching versions. Migration 054 verifies the new indexes and retires four non-unique expression indexes. The previous binary can still read the original JSON fields. For an extended rollback, recreate the retired indexes using the CREATE INDEX statements in migrations 003, 009, 028 and 029 to recover their prior query plans.

The trigger derives actor, event time and sign-in status from normalized data on insert. The application cannot override those values through a supplied lookup field. Indexed comparisons avoid evaluating JSON extraction for every source record under row-level security. RLS and the existing backlog limit remain enabled.

[Local mixed-workload results and limitations](LOAD-RESULTS.md)

### Local PostgreSQL performance profile

For a single-node loopback installation with sufficient free memory and disk, the optional [performance overlay](../compose.performance.yaml) sets 512 MB shared buffers, a 4 GB WAL checkpoint target and pglz compression for full-page images. The WAL target is a soft limit. Allow additional space for retained WAL, replicas, backups and temporary files. The profile keeps synchronous commits, full-page writes and fsync enabled. It does not configure the HA or managed database profiles.

Take a verified backup first. Schedule a database restart, then run from the repository root.

```sh
touch .omnitrix-local/performance.enabled
deploy/compose/local.sh config -q
deploy/compose/local.sh up -d --no-deps --wait db
deploy/compose/local.sh exec -T app /usr/local/bin/omnitrix ready
```

Use the wrapper for subsequent restarts. To return to the default profile, move the marker to a different name and recreate the database service with the same wrapper. The named volume stays in place. Check the database logs and actual recovery times before adopting larger checkpoint intervals.

### Continuous 24-hour qualification

The Linux soak profile runs a local HTTP test server and an isolated PostgreSQL 16 cluster over a private Unix socket. It never loads the demo credentials. Use a quiet machine with Go, Python 3, Bash 5.1+ and PostgreSQL 16 installed. Check available disk before running. The preceding mixed profile used roughly 1 GB per 210,000 events. Allow additional room for index growth, logs, the independent reconciliation and other host activity. The monitor stops intake if free space falls below 8 GiB or it loses three consecutive database samples.

From the repository root, use the short variant to verify the harness, then start the full run.

```sh
bash deploy/benchmarks/soak.sh soak-smoke
systemd-run --user --unit=omnitrix-soak-24h --property=RuntimeMaxSec=27h --property=UMask=0077 --working-directory="$PWD" /usr/bin/bash "$PWD/deploy/benchmarks/soak.sh" soak24
python3 deploy/benchmarks/summary.py
```

For five simultaneous sources, replace the unit name with `omnitrix-multi24` and the final argument with `multi24`. Use `python3 deploy/benchmarks/summary.py multi24` for progress. Each group sends five batches of 100 every ten seconds with independent credentials and normalized fixtures for Entra, Okta, Google Workspace, Windows Security and Linux journald. For a read-only spot check, run `psql -X -v ON_ERROR_STOP=1 -v end=15000 -f deploy/benchmarks/checkpoint.sql` against the private cluster after at least 15,500 receipts have settled. Advance the exclusive end in multiples of 500. Each check covers up to 15,000 events. The terminal reconciliation remains mandatory.

The single-source test submits one 100-event batch every two seconds for 24 hours. Expected totals are 4,320,000 unique events, 432,000 failed-sign-in alerts and 216,000 deliberate duplicate receipts. Twenty analyst identities alternate between alert queue, indexed keyword search and case detail requests every second. Another opens, investigates, confirms and reloads a case every ten seconds. Two detection workers and one behavior worker run concurrently. The steady soak uses 10,000 recurring actors, and does not inject a worker outage. Use the mixed profile for restart testing.

Keep the host awake, powered and the user service manager running. The test does not resume an interrupted run. Logs, status, minute resource samples and the private cluster are retained under the ignored local workspace directory. The script refuses an existing profile directory. Preserve the results and move a stopped run aside before repeating it. Do not publish the cluster or credentials. Only a terminal PASS with RECONCILED and the full duration qualifies. The longer SQL timeout and join plan override are restricted to post-run verification. No API timeout is relaxed.

### Five concurrent collectors

From the repository root run `bash deploy/benchmarks/soak.sh multi` with PostgreSQL 16 tools, Go and Python 3 installed. Use `multi-smoke` for a shorter functional check. Both create a fresh private cluster under .omnitrix-local/soak and print the directory. Inspect status, run.log, resources.csv, postgres.log and reconciliation.log. Require PASS and RECONCILED. Do not run on a customer database.

Five credentials represent Entra, Okta, Google Workspace, Windows Security and Linux journald. Each submits normalized authentication fixtures through the intake API in simultaneous groups of five 100-event requests. This tests the shared pipeline after normalization. It does not measure provider API limits, vendor authentication, polling or log parsing. The full profile schedules 500 events/s for 60 seconds and 1,500 events/s for 120 seconds, with each source replaying every twentieth group starting at group zero. Detection and behavior workers stop for the first 1,500 burst records. Twenty reader identities and one case writer continue throughout.

The harness checks each expected source and ID against its rule match, counts duplicate receipts, verifies search results and case state changes and waits for both queues to drain. Independent SQL checks persisted counts, alert anchors, projections, metering including the seed and closed revisions. Five-second samples measure host CPU, available memory, runner RSS, queue depths, WAL and disk reserve. The load test runs without an external proxy. Use separate sustained and failover profiles to qualify capacity and availability.

For existing deployments, back up the database, apply db/059_event_term_lookup.sql after 058 and recycle application connections. This scopes a PostgreSQL planner preference to the keyword trigger. To revert that preference, run `ALTER FUNCTION omnitrix.index_event_terms() RESET enable_seqscan;` and recycle connections. Keep READ COMMITTED for ingestion. Ordinary collectors take a shared transaction gate, then serialize final usage, backlog and quarantine checks. Manual replay and quota edits retain the exclusive gate. A confirmed lock timeout or deadlock rolls back before one fresh attempt. A client that loses a response must retry with the original source, IDs and payload.

### Live local load dashboard

With the isolated multi24 test running, start the sampler from the repository root before recreating the local app. The local wrapper activates a read-only directory mount when the sampler creates its output directory.

```sh
systemd-run --user --unit=omnitrix-pipeline --property=UMask=0077 --property=RuntimeMaxSec=27h --working-directory="$PWD" /usr/bin/python3 "$PWD/deploy/benchmarks/live.py"
deploy/compose/local.sh up -d --build --no-deps --wait app
node web/test/live-pipeline.mjs
```

Open Operations → Live pipeline as a local analyst. The sampler queries only the private benchmark socket. The application receives aggregates without database credentials or event content. Each minute the sampler checks the most recent 15,000 expected IDs excluding 500 in flight, with per-source p95 receipt-to-alert latency. Replay acknowledgements are excluded from throughput. Queue depths are capped at 20,001 by the resource monitor. CPU, disk and available memory refer to the host, RSS to the test runner.

The multi24 profile requests a transient systemd sleep and idle inhibitor. Keep the machine plugged in and the lid open. The inhibitor releases if battery charge falls to 20% while discharging. It does not prevent shutdown, forced sleep or power loss. Run the sampler alongside the benchmark and check Sleep protection in the live dashboard.

The monitor schedules resource samples against a monotonic clock to avoid accumulating query time. The confirmation gate checks both streams for backward timestamps, gaps over 90 seconds, missing start or end coverage and incomplete intake. A snapshot over 150 seconds old while running is stale. A passing final reconciliation cannot establish continuous availability across a system suspend. Preserve the original run logs. The transient sampler stops after 27 hours or on reboot.
