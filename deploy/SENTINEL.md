# Microsoft Sentinel connector

The connector reads incidents from one Microsoft Sentinel workspace through the commercial Azure Resource Manager API. It maps incident snapshots into Omnitrix's OCSF 1.3 Detection Finding profile, retaining the incident ID, workspace, title, severity, status, and timestamps. One rule creates one alert per source and Sentinel incident. Later revisions remain separate searchable events and preserve the existing alert. [Sentinel Incidents API](https://learn.microsoft.com/en-us/rest/api/securityinsights/incidents/list?view=rest-securityinsights-2025-09-01)

1. Grant a tenant-specific Entra application the read-only **Microsoft Sentinel Reader** role scoped to the target workspace. Store the application secret in the runner's secret manager.
2. Create a deployment-managed Omnitrix collector with its own token digest and set `sentinel_workspace` to the full Log Analytics workspace resource ID. Configure the same workspace on the runner. Intake enforces this binding. Use a separate source and secret set for each workspace.
3. Build and install `sentinel-connector` and schedule it every five minutes. Use a protected writable state directory and check collector health in **Operations**.

| Setting | Purpose |
| --- | --- |
| `SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID` | Entra tenant and application GUIDs |
| `SENTINEL_CLIENT_SECRET_FILE` | Protected app credential file |
| `SENTINEL_WORKSPACE_RESOURCE_ID` | `/subscriptions/{id}/resourceGroups/{group}/providers/Microsoft.OperationalInsights/workspaces/{name}` |
| `SENTINEL_STATE_DIR` | Existing persistent directory writable by the job account |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake and workspace-bound collector credential |

The poll uses a five-minute lag and 15-minute overlap. It advances the checkpoint only after all pages are durably acknowledged. Retries use stable snapshot IDs, and provider incident IDs deduplicate alerts across revisions. Pagination and incident IDs must stay under the configured ARM workspace.

## Individual alerts

Run a second scheduled invocation with `SENTINEL_FEED=alerts`, a dedicated Omnitrix source and token, and a persistent state directory. Register its `sentinel_workspace` with the same ARM workspace resource ID. The default invocation continues collecting incidents. Grant the Entra application workspace metadata read and Log Analytics query access to the `SecurityAlert` table. The job resolves the workspace GUID through ARM and queries just that workspace using the Azure Monitor Logs v1 API. [Workspace metadata API](https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/get?view=rest-loganalytics-2025-02-01) · [SecurityAlert table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/SecurityAlert)

The alert feed includes individual SecurityAlert records regardless of incident membership. It maps the system alert ID, display name, severity, status, and generation time to the OCSF Detection Finding profile. It polls by Log Analytics ingestion time, so an old alert arriving late can still be collected. It checkpoints separately from incidents and splits busy windows before acknowledging them. Partial query responses and exhausted query limits keep the window pending. Repeated snapshots are deduplicated by content, and one Omnitrix alert is created per source, workspace, and system alert ID.
