# Microsoft 365 audit connector

The connector polls the commercial Microsoft 365 Management Activity API at `manage.office.com`. It imports a bounded projection of audit records with the Microsoft organization, audit ID, timestamp, workload, operation, actor and result. Explicit `UserLoginFailed` activity from the Azure Active Directory workload feeds the existing **Failed sign-in** rule. Other records are searchable audit telemetry. [Microsoft API reference](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference) · [Audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)

1. Enable unified audit logging and grant the tenant's Entra app the **Office 365 Management APIs** application permission `ActivityFeed.Read` with administrator consent. Enable the selected feed subscription before starting the job. Manage subscriptions separately so polling cannot change an existing subscription or webhook.
2. Provision a deployment-managed collector with a dedicated token for each workspace and feed. Set `m365_tenant_id` to the Microsoft organization GUID on its collector config entry alongside `tenant`, `source`, and the token's `sha256` digest. Set the same Microsoft organization in the runner configuration. Use a separate source for each feed. Omnitrix derives workspace identity from the token and rejects audit records from a different Microsoft organization.
3. Install `m365-connector` and schedule it every five minutes. Use a protected writable state directory, preserve it across restarts, and check the source in **Operations**.

| Setting | Purpose |
| --- | --- |
| `M365_TENANT_ID`, `M365_CLIENT_ID` | Microsoft organization and application GUIDs |
| `M365_CLIENT_SECRET_FILE` | Protected file containing the application secret |
| `M365_PUBLISHER_ID` | Publishing organization's tenant GUID for Microsoft rate limiting |
| `M365_CONTENT_TYPE` | One of `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, or `Audit.General` |
| `M365_STATE_DIR` | Existing persistent directory writable by the job account |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake endpoint and protected tenant-bound collector token |

The checkpoint advances after every page and content blob in the window has been durably acknowledged by intake. A failed or partially acknowledged poll retries from that checkpoint with stable audit IDs. The first poll covers roughly one hour plus overlap, ending five minutes behind the current time. Subsequent polls advance up to an hour and overlap by 15 minutes. Long provider retry delays persist across job runs. The job reports a checkpoint error if the saved position is more than six days behind the polling cutoff. Investigate gaps before resetting state because Microsoft keeps content available for a limited period.
