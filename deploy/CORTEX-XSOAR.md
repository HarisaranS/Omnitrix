# Cortex XSOAR connector

The connector reads incidents through the Cortex XSOAR 8 public API. It maps incident snapshots to Omnitrix's OCSF 1.3 Detection Finding profile and retains incident ID, title, severity, workflow status, and timestamps. The rule creates one Omnitrix alert per source and incident. [Cortex XSOAR 8 API](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSOAR-8-API/Automations)

1. Create a read-only Standard API key in the target XSOAR tenant and copy its API URL. In a multi-tenant deployment, use the child tenant's API endpoint and key.
2. Register a deployment-managed Omnitrix collector with a dedicated token digest. Set `cortex_xsoar_host` to the lowercase API hostname. Use a dedicated source, token, and state directory for each XSOAR tenant. Intake verifies that hostname against the authenticated collector binding.
3. Schedule `cortex-xsoar-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `CORTEX_XSOAR_API_URL` | HTTPS origin of the tenant's XSOAR API |
| `CORTEX_XSOAR_API_KEY_ID`, `CORTEX_XSOAR_API_KEY_FILE` | Standard API key ID and mounted secret |
| `CORTEX_XSOAR_ACCOUNT` | Account value to require when XSOAR includes a nonempty incident account |
| `CORTEX_XSOAR_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake URL and hostname-bound token |

The feed polls incident creation time with a five-minute lag and 15-minute overlap. It records revisions seen while incidents are in that window. The durable checkpoint advances only after all pages are acknowledged. Interrupted requests and throttling replay the pending window with stable snapshot IDs. Inconsistent pagination keeps the checkpoint pending. A poll exceeding 500 pages or a checkpoint older than 30 days surfaces an error in Operations.
