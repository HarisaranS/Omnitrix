# IBM QRadar SOAR connector

The connector reads incidents through the organization-scoped IBM QRadar SOAR API. It maps the incident ID, name, severity, workflow status, and modification timestamp to Omnitrix's OCSF 1.3 Detection Finding profile. Each incident produces one alert per source. Revisions remain searchable as evidence. [IBM QRadar SOAR REST API](https://www.ibm.com/support/pages/rest-api)

1. Create a read-only API key in the target SOAR organization with permission to read incidents. Keep its secret in the runner's secret manager.
2. Register a dedicated Omnitrix collector token with `qradar_soar_account` set to the lowercase API hostname and organization ID joined by a colon, for example `soar.example.com:7`. Use separate credentials, sources, and state directories for different organizations. The collector requests only that organization's incident endpoint and checks the organization field when returned. Intake verifies the hostname and organization against the authenticated collector binding.
3. Schedule `qradar-soar-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `QRADAR_SOAR_API_URL` | HTTPS origin of the QRadar SOAR API |
| `QRADAR_SOAR_ORG_ID` | Numeric SOAR organization ID |
| `QRADAR_SOAR_API_KEY_ID`, `QRADAR_SOAR_API_KEY_SECRET_FILE` | API key ID and mounted secret |
| `QRADAR_SOAR_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and organization-bound token |

The feed polls by incident modification time with a five-minute lag and 15-minute overlap, so incidents created before the window can still contribute revisions. It pages by increasing incident ID and advances the checkpoint only after Omnitrix acknowledges the entire window. Transient failures and throttling replay that window with stable event IDs. A checkpoint older than 30 days or a run exceeding the 500-query limit surfaces an error in Operations.
