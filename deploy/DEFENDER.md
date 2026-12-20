# Microsoft Defender for Endpoint

The connector reads Defender for Endpoint alerts through Microsoft Graph in the public Microsoft cloud. It imports allowlisted alert metadata and device and file observations, including reported SHA-256 hashes. It sends those observations to the normal Omnitrix ingestion and detection pipeline. Analysts can open endpoint evidence from the resulting alert or case and follow links to immutable event snapshots. Omnitrix case status is managed independently from Microsoft Defender.

## Configure a workspace

1. Apply migrations `019_defender_connector.sql` and `020_defender_evidence_indexes.sql`. Run migration 020 outside a transaction because it builds indexes concurrently.
2. Register a Microsoft Entra application in the Microsoft tenant that owns the telemetry. Grant the Microsoft Graph **application** permission `SecurityAlert.Read.All` and grant administrator consent. Store the client secret in the deployment’s secret manager. [Microsoft Graph permissions and alert API](https://learn.microsoft.com/graph/api/security-list-alerts_v2)
3. In Omnitrix **Setup → Connectors**, register a **Microsoft Defender for Endpoint** connector. Enter the same Microsoft tenant ID and the reference to the collector token. Save the one-time collector token in the deployment’s secret manager. For a statically provisioned collector, set `defender_tenant_id` on its credential entry. Keep the binding identical across token rotations.
4. Run an isolated job per connector binding with a protected state directory and separate credentials. Provide the following environment.

| Variable | Value |
| --- | --- |
| `DEFENDER_TENANT_ID` | Microsoft Entra tenant UUID, matching the connector binding |
| `DEFENDER_CLIENT_ID` | Entra application client UUID |
| `DEFENDER_CLIENT_SECRET_FILE` | File containing the Entra app secret |
| `DEFENDER_CHECKPOINT_FILE` | Durable writable file path unique to this connector |
| `OMNITRIX_INGEST_URL` | HTTPS URL ending in `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN_FILE` | File containing the Omnitrix collector token |

Run `defender-connector` every five minutes using the deployment scheduler. The supplied systemd job and timer templates can run one instance, with distinct units or an external scheduler for additional workspaces. The initial poll reaches back 40 minutes from the polling cutoff, which trails the current time by three minutes. Later polls use a ten-minute overlap and advance up to thirty minutes at a time. Preserve the checkpoint and its retry state across restarts.

In **Operations**, check connector health and history for throttling, access errors, Microsoft tenant mismatch, or rejected ingestion. The job retries transient failures and honors Graph’s `Retry-After`. A partially delivered window resumes from the last committed checkpoint. Repeated observations are deduplicated. Updated observations add evidence snapshots under the same Omnitrix alert.
