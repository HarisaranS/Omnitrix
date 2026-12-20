# Splunk SOAR connector

The connector imports Splunk SOAR incident containers of type `case` through the REST Containers API. It maps the container ID, name, severity, status, and timestamps to Omnitrix's OCSF 1.3 Detection Finding profile. Each source and container produces one Omnitrix alert. [Splunk SOAR REST Containers API](https://help.splunk.com/en/splunk-soar/soar-cloud/rest-api-reference/container-endpoints/rest-containers)

1. Create a Splunk SOAR automation user with read access to cases in the target tenant. Mount its token from the runner's secret manager.
2. Register a dedicated Omnitrix collector token and set `splunk_soar_account` to the lower-case SOAR API hostname and numeric tenant ID joined by a colon, for example `soar.example.com:7`. Use separate credentials, sources, and state directories for different tenants. The collector checks the tenant ID on every returned container and intake checks the credential binding.
3. Schedule `splunk-soar-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `SPLUNK_SOAR_API_URL` | HTTPS origin of the SOAR API |
| `SPLUNK_SOAR_TENANT_ID` | Numeric SOAR tenant ID |
| `SPLUNK_SOAR_API_TOKEN_FILE` | Mounted SOAR automation token |
| `SPLUNK_SOAR_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and tenant-bound token |

The feed polls by creation time with a five-minute lag and 15-minute overlap. Updates observed during the overlap remain searchable as snapshots. It pages by increasing container ID, and the checkpoint advances only after Omnitrix acknowledges the entire window. Transient errors and throttling replay that window. A checkpoint older than 30 days or a run exceeding the 500-query limit surfaces an error in Operations.
