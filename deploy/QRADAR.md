# IBM QRadar connector

The connector reads offenses through QRadar SIEM REST API 25.0. It maps offense snapshots to Omnitrix's OCSF 1.3 Detection Finding profile and retains offense ID, status, description summary, severity, and persistence timestamps. Each offense creates one Omnitrix alert. Updates remain searchable as evidence. QRadar severity 0–3 maps to low, 4–6 to medium, 7–8 to high, and 9–10 to critical. [QRadar Offenses API](https://ibmsecuritydocs.github.io/qradar_api_25.0/25.0--siem-offenses-GET.html) · [OCSF Detection Finding schema](https://schema.ocsf.io/1.3.0/classes/detection_finding)

1. Create a read-only QRadar authorized-service token whose security profile is limited to the target domain. The connector imports offenses explicitly assigned to that single domain.
2. Register a deployment-managed Omnitrix collector with a dedicated token digest. Set `qradar_account` to the lowercase console hostname followed by a colon and the numeric domain ID, for example `qradar.example.com:7`. Assign each console and domain a dedicated source, credentials, and state directory.
3. Schedule `qradar-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `QRADAR_API_URL` | HTTPS DNS origin of the QRadar console with normal certificate verification |
| `QRADAR_DOMAIN_ID` | Canonical numeric domain ID |
| `QRADAR_API_TOKEN_FILE` | Mounted QRadar authorized-service token |
| `QRADAR_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and console/domain-bound collector token |

The connector polls by the last persistence timestamp with a five-minute lag and a 15-minute overlap. It verifies the domain returned on each offense, pages by increasing offense ID, and advances the checkpoint only after intake acknowledges the entire window. Transient failures replay the pending window with stable snapshot IDs. A checkpoint older than 30 days or a window that reaches the 500-query limit surfaces an error in Operations.
