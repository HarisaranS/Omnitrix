# Stage 4 deployment

Stage 4 keeps the existing HTTPS collector contract and authoritative PostgreSQL event store. Intake validates records before acquiring the tenant lock, inserts a batch in one database statement, and reconciles retry outcomes in bulk. Each tenant's outstanding queue is bounded. Workers claim rows using `SKIP LOCKED` and commit alerts and queue progress together. Multiple intake or worker processes can share the same database. When using native OIDC, keep browser traffic on the session-owning instance because Stage 3 sessions remain process-local.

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

Open **Related events** in an alert to inspect other events with the same normalized actor and an event timestamp within 15 minutes before or after the alert's source event. The API returns up to 50 recent matches with alert links for investigation. It includes late arrivals and preserves each event and alert independently. Treat matching actors and times as evidence to review during an investigation.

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
