# ServiceNow Security Incident Response connector

The connector reads `sn_si_incident` through the ServiceNow Table API v2. It maps the incident ID, short description, priority, workflow state, and timestamps to Omnitrix's OCSF 1.3 Detection Finding profile. Each incident creates one alert per source, and revisions remain searchable. [Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html) · [Security Incident table](https://www.servicenow.com/docs/r/security-management/security-incident-response/build-activities.html)

1. Configure an inbound OAuth client credentials application associated with a dedicated integration user. Give the user read access to the required SIR fields in the exact target domain and set the user's timezone to UTC. [ServiceNow inbound client credentials](https://www.servicenow.com/docs/r/platform-security/authentication/client-credentials.html)
2. Register a dedicated Omnitrix collector token. Set `servicenow_sir_account` to the lowercase instance hostname and domain ID joined by a colon, for example `acme.service-now.com:global`. Use the literal `global` only for records in the global domain. The connector verifies the returned domain for every record, and intake checks the hostname and domain against the authenticated collector binding.
3. Schedule `servicenow-sir-connector` every five minutes and check its status in **Operations**.

| Setting | Purpose |
| --- | --- |
| `SERVICENOW_SIR_API_URL` | HTTPS origin of the ServiceNow instance |
| `SERVICENOW_SIR_DOMAIN_ID` | Domain sys_id or `global` |
| `SERVICENOW_SIR_CLIENT_ID`, `SERVICENOW_SIR_CLIENT_SECRET_FILE` | OAuth application client ID and mounted secret |
| `SERVICENOW_SIR_STATE_DIR` | Existing persistent writable directory |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake URL and domain-bound token |

The feed polls by modification time with a five-minute lag and 15-minute overlap. It advances the checkpoint only after Omnitrix acknowledges every page. Changes in the reported total, missing rows, and repeated IDs leave the window pending. Temporary failures replay that window with stable snapshot IDs. A checkpoint older than 30 days or a run exceeding the 500-page limit surfaces an error in Operations.
