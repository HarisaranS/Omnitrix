# Tenable Vulnerability Management

Run one read-only export job per workspace and Tenable account. This imports existing scan results from cloud.tenable.com. It never starts scans or changes devices. Keep credentials in restricted files on the worker. Limit the service account to export access for the intended assets. Use the existing Omnitrix application database role with migrations through 058.

```sh
export OMNITRIX_CONFIG=/etc/omnitrix/config.json
export DATABASE_URL_FILE=/run/secrets/database_url
export OMNITRIX_TENABLE_TENANT=local
export TENABLE_ACCESS_KEY_FILE=/run/secrets/tenable_access
export TENABLE_SECRET_KEY_FILE=/run/secrets/tenable_secret
omnitrix tenable-sync
```

Run again after a completed rescan or use the built-in scheduler below. Each run requests full available low through critical finding history, polls for completion and downloads chunks. Budget 45 minutes per job and up to 64 MiB per response. Watch exit status and counts. A failed job can leave committed records. Replay is safe. Investigate invalid records (including active findings without CVSS), manual reference conflicts and unmatched assets before retrying.

## Match inventory

A new scanner UUID binds to one unique inventory FQDN, ignoring case and trailing dots. Conflicting IPv4 values prevent automatic matching. An IP alone cannot establish ownership. To inspect unresolved identities, run the following in an authorized workspace database session with the tenant context set.

```sql
SELECT external_id, fqdn FROM omnitrix.tenable_assets
WHERE tenant=current_setting('omnitrix.tenant') AND asset_id IS NULL;
```

Register missing assets or set TENABLE_ASSET_MAP_FILE to a protected JSON object mapping lowercase Tenable UUIDs to Omnitrix asset UUIDs. Verify each mapping independently. Rerun the job. Existing bindings cannot be reassigned by the file. Never repoint a workspace to a different account.

## Validate remediation

In Vulnerabilities, inspect the Tenable status and observation time. Active findings inherit inventory ownership and a 30-day deadline. The key combines workspace, scanner asset, plugin, port and protocol. Changes preserve assignment and deadlines. The connector does not infer known exploitation from CVSS.

Submit a fix for review and sync again after the scanner reports a new observation. Only explicit FIXED results verify remediation. Missing rows cannot close findings. An active result after submission returns the item to work, and recurrence after verification reopens it. Inspect the history for the connector actor and observation time. A first-ever fixed result stores a timestamp without creating a backlog item.

## Schedule a worker

Set OMNITRIX_TENABLE_INTERVAL_MINUTES to 5–10080 in the worker or all-mode process alongside the tenant, database and key file settings above. Restart that process. Leave the interval unset for manual operation. Use one consistent schedule per workspace across replicas. Avoid combining external timers with the built-in scheduler.

For the local Compose stack, set OMNITRIX_TENABLE_TENANT, OMNITRIX_TENABLE_INTERVAL_MINUTES and both TENABLE_*_KEY_FILE paths in the protected local compose.env. Use absolute paths readable by the container UID. Keep the keys outside the repository. Create an empty .omnitrix-local/tenable.enabled file and run `deploy/compose/local.sh up -d --no-deps --wait app`. The overlay defaults to 60 minutes. Remove the marker and recreate the app to disable the worker. Health retains the last known schedule and shows overdue if the worker stops reporting.

Open **Vulnerabilities → Tenable sync**. The worker checks for due work every 30 seconds. PostgreSQL stores the next run, last success and consecutive failures. A failed export retries after 1, 2, 4, 8 minutes and so on, capped at the smaller of 60 minutes and the configured interval. A crashed job can be reclaimed after 50 minutes. A completed export needing data review waits for the regular interval.

Workspace administrators can select **Resolve asset**, compare both identifiers and confirm the inventory link. The link and audit record commit together. Scheduled workers pick up the follow-up request on the next available check. For manual imports run tenable-sync again. A conflicting file mapping must be corrected separately.

## Local regression tests

Use a disposable migrated database. Run `go test ./cmd/omnitrix -run TestTenable -count=1` with OMNITRIX_TEST_DATABASE set. For the optional Chromium resolution test, enable OMNITRIX_TEST_TENABLE=1 in the browser suite. This fixture requires psql, PGHOST pointing to the test Unix socket directory, PGPORT, PGDATABASE and the matching URL `postgresql://omnitrix_app@/DATABASE?host=SOCKET_DIRECTORY&port=PORT&sslmode=disable`.
