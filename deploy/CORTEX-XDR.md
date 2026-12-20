# Cortex XDR connector

The connector reads issues from the Cortex XDR 5.x Issues API for one tenant. It maps issue snapshots to Omnitrix's OCSF 1.3 Detection Finding profile, with the issue ID, title, severity, status, and timestamps. The rule creates one alert per source and issue. Informational severity maps to low in the alert queue. [Cortex XDR Issues API](https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR-Platform-APIs/Retrieve-issues-based-on-filters) · [OCSF Detection Finding schema](https://schema.ocsf.io/1.3.0/classes/detection_finding)

1. In the Cortex XDR tenant, copy the API URL and create a **Standard** API key with read access to issues. Store the key in the job's secret manager.
2. Configure a deployment-managed Omnitrix collector with a dedicated token digest and set `cortex_xdr_host` to the lowercase DNS hostname of that API URL. Keep the key, source, intake token, and persistent state directory dedicated to this Cortex tenant. The collector uses that TLS endpoint for all API requests, and Omnitrix intake checks the endpoint hostname against the authenticated collector binding.
3. Run `cortex-xdr-connector` every five minutes and check the source status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `CORTEX_XDR_API_URL` | HTTPS origin copied from the Cortex console |
| `CORTEX_XDR_API_KEY_ID` | Numeric Standard API key ID |
| `CORTEX_XDR_API_KEY_FILE` | Mounted Standard API key |
| `CORTEX_XDR_STATE_DIR` | Existing persistent directory writable by the job |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS event intake and hostname-bound token |

The collector polls by issue insertion time, using a five-minute lag and 15-minute overlap. It captures revisions seen during that overlap. Each successful run advances the durable checkpoint by up to one hour, after every page has been acknowledged. Retryable failures and rate limits replay the pending window with stable snapshot IDs. An incomplete result, a window exceeding 500 pages, or a checkpoint older than 30 days surfaces an error in Operations.
