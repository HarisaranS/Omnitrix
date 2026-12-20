# SentinelOne connector

The connector reads endpoint threats for one SentinelOne account through the Management Console v2.1 Threats API. Omnitrix stores snapshots using its OCSF 1.3 Detection Finding profile, with the provider's modification timestamp and Create or Update activity. Evidence retains the threat ID, account ID, title, confidence, incident status, and timestamps. Malicious confidence maps to high alert severity. Other confidence values map to medium. Later snapshots remain searchable under the same provider threat ID without generating another alert. [SentinelOne Management Console workflows](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/mgmt-console-api/references/WORKFLOWS.md) · [OCSF Detection Finding schema](https://schema.ocsf.io/1.3.0/classes/detection_finding)

1. Create a read-only API token with threat access for the target SentinelOne account. Store it in the job's secret manager.
2. Create a deployment-managed Omnitrix collector with its own token digest and set `sentinelone_account_id` to the SentinelOne account ID as a string. Give each onboarded account its own source, token, and state directory. Intake checks the account against the authenticated collector binding.
3. Schedule `sentinelone-connector` every five minutes. Check its status in **Operations** and set the freshness threshold for the expected threat volume.

| Setting | Purpose |
| --- | --- |
| `SENTINELONE_CONSOLE_URL` | HTTPS console origin with a DNS hostname |
| `SENTINELONE_ACCOUNT_ID` | Numeric SentinelOne account ID |
| `SENTINELONE_API_TOKEN_FILE` | Mounted read-only SentinelOne API token |
| `SENTINELONE_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS event intake and account-bound token |

The poll runs five minutes behind real time with a 15-minute overlap. Its initial window covers one hour plus the overlap. It advances by up to one hour only after Omnitrix acknowledges every page. A retry replays the pending window using stable snapshot IDs. The runner makes up to three attempts for temporary failures and stores long rate-limit delays across invocations. A checkpoint older than 30 days or a window exceeding 500 pages surfaces an error in Operations. Native coverage is for endpoint threats from the Threats API.

## Cloud Detection alerts

Run a second scheduled invocation with `SENTINELONE_FEED=cloud` and `SENTINELONE_SITE_ID` set to the numeric site ID. Register a dedicated source and intake token with both `sentinelone_account_id` and `sentinelone_cloud_site_id`. Use a SentinelOne API token with Cloud Detection read access scoped to that site. The collector filters by account and site, verifies the returned site on every alert, and rejects conflicting account IDs when present. Intake independently checks both bindings. The default feed continues collecting endpoint threats. [SentinelOne API scope guidance](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/scope.md)

Cloud Detection uses its own durable checkpoint and pulls by alert creation time with the same lag, overlap, and retry policy. Revisions seen during the overlap remain searchable. The OCSF Detection Finding profile retains alert ID, rule name, severity, status, and timestamps, with one Omnitrix alert per source, account, site, and alert ID.
