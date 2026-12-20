# Trend Micro Vision One connector

The connector reads regional Vision One Workbench v3 alerts and maps them to Omnitrix's OCSF 1.3 Detection Finding profile. It retains the Workbench ID, model, severity, status, and timestamps. Later revisions remain searchable and share the same Omnitrix alert. [Vision One API authentication](https://automation.trendmicro.com/xdr/Guides/Authentication/) · [OCSF Detection Finding schema](https://schema.ocsf.io/1.3.0/classes/detection_finding)

1. In Vision One, create a dedicated API key with read access to Workbench alerts and the business profile. Copy the Business ID from Business Profile.
2. Register a deployment-managed Omnitrix collector with its own token digest. Set `vision_one_account` to the region and lowercase Business ID joined by a colon. The collector checks the API key's authenticated Business Profile before reading alerts, and intake verifies the regional business against the Omnitrix credential. Use a dedicated source, tokens, and state directory per business.
3. Schedule `vision-one-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `VISION_ONE_REGION` | `au`, `ca`, `eu`, `id`, `in`, `jp`, `mea`, `sg`, `uk`, `us`, or `za` |
| `VISION_ONE_BUSINESS_ID` | Lowercase UUID from Vision One Business Profile |
| `VISION_ONE_API_KEY_FILE` | Mounted Vision One API key |
| `VISION_ONE_STATE_DIR` | Existing persistent directory writable by the runner |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and business-bound collector token |

The collector polls by update time with a five-minute lag and 15-minute overlap. Pagination stays on the regional Workbench endpoint. It advances the checkpoint by up to one hour only after Omnitrix acknowledges all pages. Transient failures and throttling replay the pending window with stable snapshot IDs. Long `Retry-After` delays persist across invocations. A checkpoint older than 30 days or a window exceeding 500 pages surfaces an error in Operations.

## Observed Attack Techniques

Run a second job with `VISION_ONE_FEED=oat` and `VISION_ONE_OAT_CUSTOMER_ID` set to the lowercase `customerId` UUID returned on detections for the business. Register a dedicated source and token with both `vision_one_account` and `vision_one_oat_customer_id`. Give the API key read access to Observed Attack Techniques and Business Profile. Omnitrix verifies the authenticated business before querying and the customer ID on each detection. The default feed continues collecting Workbench alerts. [Trend Micro's OAT connector reference](https://github.com/trendmicro/trendai-sentinel-ccf-data-connector)

OAT tracks its own durable checkpoint by ingestion time so late detections are collected. Its OCSF Detection Finding uses the detection timestamp and retains the detection UUID, risk level, MITRE ATT&CK IDs, and customer ID. The intake and detection pipeline deduplicate by provider UUID within the configured source and customer, including when a repeated copy has a different ingestion timestamp.
