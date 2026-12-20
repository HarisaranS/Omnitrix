# Google Workspace audit connector

This connector uses the Admin SDK Reports API for the `login`, `admin`, or `drive` application, one per job. It imports the customer ID, activity ID and time, actor email when present, and event names. An explicit `login_failure` in the login report feeds the existing **Failed sign-in** rule. Audit parameters and sensitive parameters are excluded. [Reports API activities.list](https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list) · [Google Workspace login activity](https://developers.google.com/workspace/admin/reports/v1/guides/manage-audit-login)

1. Enable the Admin SDK API and configure domain-wide delegation for a dedicated service account with the `https://www.googleapis.com/auth/admin.reports.audit.readonly` scope. Use a delegated subject authorized to read the chosen report. Protect the service-account key as a high-impact credential. [Reports API scopes](https://developers.google.com/workspace/admin/reports/auth)
2. Create a deployment-managed collector credential for each workspace and application. Set `workspace_customer_id` to the explicit Google customer ID on the collector configuration entry alongside its Omnitrix `tenant`, `source`, and token `sha256`. Use separate source names for different applications. Omnitrix derives workspace identity from the credential and verifies the customer again at intake.
3. Install `google-workspace-connector` and schedule it every five minutes. Preserve the protected state directory between runs and check poll health in **Operations**.

| Setting | Purpose |
| --- | --- |
| `GWS_CUSTOMER_ID` | Explicit Google customer ID, matching the collector configuration |
| `GWS_DELEGATED_SUBJECT` | Workspace user email for delegated API access |
| `GWS_APPLICATION` | `login`, `admin`, or `drive` |
| `GWS_SERVICE_ACCOUNT_FILE` | Protected service-account JSON key file |
| `GWS_STATE_DIR` | Existing persistent directory writable by the job account |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and protected collector credential |

The polling cutoff is 15 minutes behind the clock. The first run reads the preceding hour plus two hours of overlap. Later polls advance in steps of at most one hour and reuse the overlap to pick up late reports. The cursor advances after all pages are acknowledged. Intake deduplicates retries using stable IDs derived from the Google activity identity. The connector persists long provider retry delays across invocations. Reports arriving outside the overlap may require a deliberate backfill. Investigate any gap before replacing state.
