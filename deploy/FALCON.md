# CrowdStrike Falcon connector

The connector reads alerts for a single CrowdStrike Falcon customer ID (CID) through the combined Alerts API. It maps each snapshot to Omnitrix's OCSF 1.3 Detection Finding profile using class 2004, the provider modification time, and Create or Update activity. The evidence contains the composite alert ID, CID, title, severity, status, and timestamps. Unknown severity maps to medium in the alert queue. Subsequent snapshots remain searchable and preserve the original alert. [CrowdStrike Alerts API](https://developer.crowdstrike.com/api-reference/collections/alerts/) · [OCSF Detection Finding schema](https://schema.ocsf.io/1.3.0/classes/detection_finding)

1. Create a Falcon OAuth API client for the customer with **Alerts: Read**. Mount its secret into the runner.
2. Register a deployment-managed collector with a dedicated token digest and set `falcon_cid` to the lowercase 32-character Falcon CID. Use a dedicated source, token, and state directory for each customer. Intake verifies the CID against the authenticated collector's binding.
3. Install `falcon-connector` and schedule it every five minutes. Check its status in **Operations**. Set the freshness threshold to account for the expected volume of alerts.

| Setting | Purpose |
| --- | --- |
| `FALCON_REGION` | `us-1`, `us-2`, `us-3`, `eu-1`, `us-gov-1`, or `us-gov-2` |
| `FALCON_CID`, `FALCON_CLIENT_ID` | Bound Falcon customer ID and OAuth client ID |
| `FALCON_CLIENT_SECRET_FILE` | Mounted API client secret |
| `FALCON_STATE_DIR` | Existing persistent directory writable by the runner |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS event intake and customer-bound collector token |

The first run covers the most recent hour plus 15 minutes of overlap, ending five minutes behind real time. Each successful poll advances the checkpoint by up to one hour, after intake acknowledges every page. Recovery replays the pending window. Stable snapshot IDs deduplicate events, and composite alert IDs deduplicate detections within a tenant and source. Temporary errors retry up to three attempts per invocation. Long `Retry-After` periods are persisted between invocations. A checkpoint over 30 days old or a window exceeding 500 pages surfaces an error in Operations. Keep the state directory for troubleshooting and recovery.
