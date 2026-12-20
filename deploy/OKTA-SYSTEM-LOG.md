# Okta System Log connector

This job polls the System Log API for a single Okta organization. It retains the event UUID, publication time, event type, actor identifier, and outcome. The existing **Failed sign-in** rule receives `user.session.start` events with outcome `FAILURE`. Other event types remain searchable audit telemetry. [Okta System Log query](https://developer.okta.com/docs/reference/system-log-query/)

1. Create a dedicated Okta API token with a service identity limited to the permissions required to read the System Log. This connector uses SSWS authentication. Keep the token in a protected file and rotate it through your credential management process. [Okta System Log API](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/systemlog)
2. Create a deployment-managed Omnitrix collector with a dedicated token for the workspace. Set `okta_org` to the exact lowercase Okta hostname on its collector configuration entry, alongside `tenant`, `source`, and token `sha256`. Configure the runner with the same hostname. Intake rejects events from a different hostname binding.
3. Install `okta-connector`, schedule it every five minutes, and monitor the source in **Operations**.

| Setting | Purpose |
| --- | --- |
| `OKTA_ORG_HOST` | Lowercase DNS hostname, for example `example.okta.com` |
| `OKTA_API_TOKEN_FILE` | Protected file containing the Okta API token |
| `OKTA_STATE_DIR` | Existing persistent directory writable by the job account |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake endpoint and protected workspace collector token |

The collector requests bounded publication-time windows and follows pagination only on the configured HTTPS org and System Log path. Polls use a five-minute lag and a one-hour overlap. The checkpoint advances after every page is durably acknowledged. Retries reuse the original event UUID and honor long Okta rate-limit delays across runs. Events published outside the overlap may require a deliberate backfill. Preserve state across restarts and investigate gaps before resetting it.
