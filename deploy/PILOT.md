# Stage 3 pilot deployment

The pilot supports Microsoft Entra sign-in logs, a single OIDC issuer for analysts, and Amazon S3 Object Lock for audit retention. Use separate identities for analysts, the Entra connector, the PostgreSQL archive role, and the S3 writer.

## Database and binaries

Create the archive role with its own credentials and no memberships. Use an administrator to apply the migrations. Apply the migrations in order from the first version your database is missing. Apply migrations through [038_evidence_signing_revocation.sql](../db/038_evidence_signing_revocation.sql) before starting the current application. See the [CloudTrail setup](CLOUDTRAIL.md) to add AWS management events to the pilot.

```sql
CREATE ROLE omnitrix_archive LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
```

```sh
psql -v ON_ERROR_STOP=1 -f db/002_audit_archive.sql
go build -trimpath -o /usr/local/bin/omnitrix ./cmd/omnitrix
go build -trimpath -o /usr/local/bin/entra-connector ./cmd/entra-connector
go build -trimpath -o /usr/local/bin/audit-archive ./cmd/audit-archive
npm --prefix web ci
npm --prefix web run build
```

Install the runtime rules and built web assets under the working directory defined by [the service](omnitrix.service), or set the existing runtime path overrides. Provision private database access and validate TLS for remote PostgreSQL connections. Keep runtime configuration in protected service environment files or inject secrets through your deployment's secret manager.

## OIDC gateway

Register a confidential web client at the pilot's fixed issuer. Register the exact callback `https://<omnitrix-host>/auth/callback`. Populate tenant memberships with the issuer's immutable `sub` values. Configure assignment and MFA in the identity provider.

Set `OMNITRIX_OIDC_ISSUER`, `OMNITRIX_OIDC_CLIENT_ID`, `OMNITRIX_OIDC_CLIENT_SECRET`, and `OMNITRIX_PUBLIC_ORIGIN`. Run the app behind the [TLS proxy template](Caddyfile) or an equivalent gateway. Set `OMNITRIX_HOST` in the proxy environment. Keep the application on loopback, restrict health routes to internal monitoring, and give the gateway its own rate limits for sign-in, callback, and collector requests.

Native OIDC uses authorization code with PKCE, issuer and audience verification, nonce and state checks, and secure server-side sessions. A configured OIDC issuer disables trusted-header authentication. The [HA profile](HA.md) stores short-lived sign-in state and session digests in PostgreSQL so web replicas can share a session. Use the provider's sign-out controls when the identity-provider session itself must end.

## Entra sign-in connector

Register a separate tenant-specific application with Microsoft Graph application permission `AuditLog.Read.All` and administrator consent. The connector uses the global-cloud Graph `v1.0/auditLogs/signIns` endpoint and app-only OAuth client credentials. [Microsoft Graph sign-in API](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0)

Configure these variables for the connector job:

| Variable | Value |
| --- | --- |
| `ENTRA_TENANT_ID` | Entra directory ID |
| `ENTRA_CLIENT_ID` | Collector application ID |
| `ENTRA_CLIENT_SECRET` | Secret injected from your secret store |
| `ENTRA_CHECKPOINT_FILE` | Persistent path such as `/var/lib/omnitrix-entra-connector/checkpoint` |
| `OMNITRIX_INGEST_URL` | Pilot HTTPS origin followed by `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN` | Token mapped to the intended Omnitrix tenant |

The job queries bounded windows ending at least five minutes behind the current time. It rechecks the prior hour for late arrivals and checkpoints only after every page has been acknowledged. Store the checkpoint on persistent storage. Each evidence record retains the vendor event ID, user ID, source time and result code. The default projection excludes sign-in names, location and IP fields. Investigate any rejected record or stale checkpoint before advancing the checkpoint, and account for the provider's own log retention when recovering an outage.

## External audit retention

Deploy [the bucket template](audit-bucket.yml) in a separately administered audit account. Set the exporter role ARN and a unique deployment prefix. The exporter requires AWS CLI with conditional PutObject support. With cross-account deployment, grant the role matching identity-policy permissions on this prefix. Provide workload credentials without deploying a static AWS key.

Configure `AUDIT_DATABASE_URL` for the dedicated archive role, `AUDIT_BUCKET`, `AUDIT_BUCKET_OWNER`, `AUDIT_PREFIX`, `AUDIT_RETENTION_DAYS`, and `AWS_REGION`. Set the retention duration from approved policy before running the exporter. COMPLIANCE retention cannot be shortened after a version is written. Set lifecycle expiry separately if your policy requires deletion after the retention window. [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)

The worker writes audit entries to versioned objects using conditional creation. It records a delivery receipt only after confirming the object version, checksum, compliance lock and expiry with the storage service. Retries verify an existing version after an ambiguous write. The worker uses bounded parallel writes. Each entry has an independent receipt, so a late database commit cannot be skipped by a global cursor.

Install the [job service](omnitrix-job@.service) and [timer](omnitrix-job@.timer) for `entra-connector` and `audit-archive`. Provision separate system users named `omnitrix-entra-connector` and `omnitrix-audit-archive` and place protected environment files in `/etc/omnitrix`. Enable the units after configuring the corresponding services. Alert on failed jobs, a connector checkpoint that falls behind, and audit records pending longer than the pilot's agreed threshold. The archive role can measure backlog age with:

```sql
SELECT count(*) AS pending, min(a.created_at) AS oldest_pending
FROM omnitrix.audit a
WHERE NOT EXISTS (SELECT FROM omnitrix.audit_archived x WHERE x.audit_id = a.id);
```

## Backup and restore drill

Define two libpq services in a protected `PGSERVICEFILE`. Set `OMNITRIX_BACKUP_SOURCE` to the source service name and `OMNITRIX_RESTORE_TARGET` to a separate, empty drill database. Provision the application and archive roles on the target cluster first, with their own restored authentication configuration. Use PostgreSQL client tools compatible with both database servers. Set `OMNITRIX_BACKUP_DIR` to a protected encrypted volume for sensitive backups.

```sh
python3 deploy/restore_drill.py
```

The drill uses one exported PostgreSQL snapshot for the backup and reference fingerprints, restores in a single transaction, compares each table's row count and SHA-256 fingerprint, and checks row policies and grants. It refuses a populated restore target. Schedule encrypted backups on independent storage according to the pilot RPO, and periodically repeat the drill against a disposable target. The drill leaves both the backup and restored database available for application smoke tests. Reconcile external audit versions after a production recovery.

## Qualification boundary

The local integration uses signed OIDC exchanges and Entra and S3 protocol fixtures. It exercises intake, replay, failed sign-in detection, evidence review, case disposition, external audit write and receipt verification. A pilot tenant and AWS bucket are provisioned separately. Validate the registered redirect, requested Entra scope, external object version and compliance retention in those services before launch.
