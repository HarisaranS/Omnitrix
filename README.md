# Omnitrix

Omnitrix is a Security Operations Center platform for small teams, enterprise SOCs, and managed security providers. The current implementation receives normalized events, evaluates versioned detections, and lets analysts investigate alerts and record case dispositions. Stage 3 adds an Entra connector, native OIDC sign-in, an external audit exporter, and a PostgreSQL restore drill. Stage 4 adds batched intake, tenant-scoped indexed search, investigation timelines, and scoped MSSP access.

See the [original product blueprint](BLUEPRINT.md) and the [engineering review and release plan](ENGINEERING.md). The [product gap analysis](PRODUCT-GAPS.md) tracks the launch work against current SOC platforms.

## Start a local deployment

With Docker Compose, Python 3 and Apache `htpasswd` installed:

```sh
python3 deploy/compose/init-local.py
deploy/compose/local.sh up --build --wait
python3 deploy/compose/smoke.py
```

Open [the local console](http://127.0.0.1:8080). Credentials are created in the private `.omnitrix-local/credentials.json` file. [Local and managed deployment profiles](deploy/DEPLOYMENT.md)

## API and worker failover

The optional HA profile runs two replicas behind health checks and shares native OIDC sign-in state in PostgreSQL. [Configuration and recovery tests](deploy/HA.md)

## Run the application

Use PostgreSQL 16, the Go toolchain specified in `go.mod` or a later patched release, and Node.js 22. For a fresh installation, run these commands in a dedicated database as a migration administrator authorized to bypass row security during the search backfill. Give the application role an authentication method suitable for your PostgreSQL deployment, such as a SCRAM password set via the interactive `psql` password prompt. The application role must have no additional role memberships.

```sql
CREATE ROLE omnitrix_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
CREATE ROLE omnitrix_archive LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
```

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f db/001_initial.sql -f db/002_audit_archive.sql -f db/003_event_search.sql \
  -f db/004_response_playbooks.sql -f db/005_copilot.sql -f db/006_compliance.sql -f db/007_identity_failover.sql -f db/008_collector_health.sql -f db/009_entity_timeline.sql -f db/010_detection_management.sql -f db/011_detection_suppression.sql -f db/012_case_coordination.sql -f db/013_case_integrations.sql -f db/014_tenant_setup.sql -f db/015_ingestion_reliability.sql -f db/016_case_activity.sql -f db/017_case_activity_audit_index.sql -f db/018_jira_sync.sql -f db/019_defender_connector.sql -f db/020_defender_evidence_indexes.sql -f db/021_endpoint_timeline.sql -f db/022_tenant_data_policy.sql -f db/023_event_archive.sql -f db/024_asset_inventory.sql -f db/025_alert_triage_groups.sql -f db/026_threat_intelligence.sql -f db/027_misp_sync.sql -f db/028_signin_sequence.sql -f db/029_managed_sequences.sql -f db/030_workspace_aliases.sql -f db/031_alias_suggestion_decisions.sql -f db/032_reopen_alias_suggestions.sql -f db/033_rollback_alias_approvals.sql -f db/034_case_tasks.sql -f db/035_case_closure_reports.sql -f db/036_case_artifacts.sql -f db/037_evidence_signing_rotation.sql -f db/038_evidence_signing_revocation.sql -f db/039_trust_signing_rotation.sql -f db/040_trust_signing_revocation.sql -f db/041_dashboard_layouts.sql -f db/042_dashboard_presets.sql -f db/043_scim_users.sql -f db/044_authored_playbooks.sql -f db/045_multistep_playbooks.sql -f db/046_compliance_schedules.sql -f db/047_saved_hunts.sql -f db/048_response_triggers.sql -f db/049_compliance_frameworks.sql -f db/050_audit_log.sql -f db/051_audit_action.sql -f db/052_behavior.sql -f db/053_event_lookups.sql -f db/054_consolidate_event_indexes.sql
npm --prefix web ci
npm --prefix web run build
go build -trimpath -o omnitrix ./cmd/omnitrix
cp config.example.json config.local.json
```

Replace the subject with the immutable subject emitted by a trusted identity gateway. Generate a random collector token with `openssl rand -hex 32` and use its SHA-256 hex digest in the config. Set `OMNITRIX_PROXY_SECRET` to a separate random secret shared with the gateway. Set `DATABASE_URL` to the restricted role's connection string and run `./omnitrix`. The app binds to `127.0.0.1:8080` by default. Optional settings are `OMNITRIX_CONFIG`, `OMNITRIX_RULES`, `OMNITRIX_WEB`, and `OMNITRIX_LISTEN`.

### Identity gateway

Serve the console and its analyst API on the same HTTPS origin through a gateway that authenticates users with a configured identity provider. Keep the Go listener private. Strip any incoming `X-Omnitrix-Subject` and `X-Omnitrix-Proxy-Secret` headers and inject them only after authentication. The subject must come from one trusted issuer or be namespaced by the gateway to avoid collisions. Forward only validated requests and apply request limits at the gateway. The dedicated collector endpoint uses bearer authentication and needs its own rate limits. Keep collector credentials and the gateway secret out of logs.

Memberships are configured per tenant. An analyst can open and update cases. A viewer can read queues, cases, and evidence. Configuration and rule changes take effect on process restart. A single shared PostgreSQL deployment provides row isolation for these profiles. The database role is trusted to set transaction scope, so keep it private to the application.

### Submit an event

```sh
curl --fail-with-body https://soc.example.net/api/v1/ingest/events \
  -H "Authorization: Bearer $COLLECTOR_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"records":[{"id":"idp-123","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2},"raw":{"message":"Failed sign-in"}}]}'
```

The first normalized schema is an [OCSF 1.3.0](https://schema.ocsf.io/1.3.0/classes/authentication)-aligned subset with a Unix timestamp in milliseconds and required numeric class, activity and status IDs. The collector supplies mapped values. It may include bounded `actor` and `message` strings and a separate optional raw JSON value. Each request accepts at most 100 records and 1 MiB. Successful batches return indexed `accepted`, `duplicate`, `conflict`, or `invalid` results. Reuse the same record ID and raw bytes on retries. If the request times out or returns 503, retry the batch. The queue and event data share one durable PostgreSQL transaction. Ensure `fsync` is enabled and provision durable storage in the database deployment.

Rules are loaded from `rules/*.yml` with an adjacent `.version` file. This release supports the Sigma authentication logsource with a single AND selection on numeric `class_uid`, `activity_id`, and `status_id` equality. Unsupported operators or conditions fail startup. Increment the version when a rule's behavior changes. Publish one rule set across all workers before restarting processing. Queued events use the rule set available when they are processed.

### Verify

Use a disposable PostgreSQL database with the migration applied and `OMNITRIX_TEST_DATABASE` set to the app role's connection string. The flow tests create uniquely named fixtures and leave them in that database. Unit tests can also be run without PostgreSQL.

```sh
go test -race -count=1 ./...
go build -trimpath -o omnitrix ./cmd/omnitrix
go build -trimpath -o /tmp/omnitrix-cloudtrail ./cmd/cloudtrail-connector
go build -trimpath -o /tmp/omnitrix-misp ./cmd/misp-connector
go build -trimpath -o /tmp/omnitrix-verify-evidence ./cmd/omnitrix-verify-evidence
npm --prefix web run build
cd web
npx playwright install chromium
OMNITRIX_BINARY=../omnitrix OMNITRIX_CLOUDTRAIL_BINARY=/tmp/omnitrix-cloudtrail \
  OMNITRIX_MISP_BINARY=/tmp/omnitrix-misp OMNITRIX_EVIDENCE_VERIFIER_BINARY=/tmp/omnitrix-verify-evidence \
  npm run test:e2e
```

The browser test supplies synthetic gateway headers and checks the built UI with the actual API and worker. The CloudTrail flow uses OpenSSL to generate a local HTTPS certificate and a fixture in place of AWS CLI. Set `OMNITRIX_CHROME` to use an installed Chromium executable.

To run the pilot workload against the disposable database, use:

```sh
OMNITRIX_RUN_LOAD=1 go test -timeout 14m -count=1 -v -run '^TestPilotLoad$' ./cmd/omnitrix
```

The workload sends 100 events/s for one minute and 500 events/s for ten minutes with approximately 1 KB records, a 10% high-severity rule match rate, and 20 concurrent analyst sessions alternating between the alert queue and case details. It checks accepted counts, detection counts, and p95 latency. Record the infrastructure and workload assumptions with any reported results.

## Response playbooks

Direct tenant analysts can use [approval-gated response playbooks](deploy/RESPONSES.md) for temporary disposition holds and priority review. Each run has an audited dry run, independent review, manual rollback, and automatic expiry.

## SOC Copilot

Open **SOC Copilot** in a case to generate a local evidence summary, follow its event citations, and record analyst feedback. [Copilot deployment and permissions](deploy/COPILOT.md)

## Compliance evidence

**Dashboards** shows ingestion volume, alert severity, and pipeline delays. Workspace administrators can save widget visibility, order, width, and the default time period. [Dashboard and release recovery guide](deploy/RELEASE-RECOVERY.md)

The [CloudTrail connector](deploy/CLOUDTRAIL.md) polls AWS management events and reports run status. The **Operations** tab shows the tenant's detection queue and the time of the latest accepted event for each configured ingestion source. Direct analysts can access it. Set `stale_after_minutes` per collector in the deployment configuration (default 60, configurable from 1 to 10,080 minutes). Collector credentials for the same tenant and source must share that threshold during rotation. Sources without received events show **Waiting for events**. Freshness reflects accepted live telemetry. Operations also shows ingestion lag, health changes, missing-data alerts, and failed records with controlled replay. [Ingestion reliability guide](deploy/INGESTION-RELIABILITY.md)
The [Microsoft Defender for Endpoint connector](deploy/DEFENDER.md) imports tenant-bound endpoint alerts and links device and file observations to Omnitrix alerts and cases.

The [Syslog gateway](deploy/SYSLOG-GATEWAY.md) buffers customer-side Syslog on disk and forwards to a single workspace over HTTPS. The [journald connector](deploy/JOURNALD.md) collects SSH events from the Linux system journal with durable outbound buffering. The [Windows Event Log connector](deploy/WINDOWS-EVENTS.md) reads failed sign-ins from a local Windows Security log and uses a durable outbound queue.

Tenant administrators can manage team roles, connector credential references, freshness settings, and pipeline tests from **Setup**. Expired events can move to tenant-scoped cold storage with retrieval from **Events → Event archive**. [Event archive setup](deploy/EVENT-ARCHIVE.md) [Workspace onboarding guide](deploy/TENANT-SETUP.md)

Cases support tenant-scoped assignment, handoffs, SLA deadlines, and an in-app escalation inbox. [Case coordination setup](deploy/CASE-COORDINATION.md) · [Case activity timeline](deploy/CASE-ACTIVITY.md) · [Slack escalation and Jira sync setup](deploy/CASE-INTEGRATIONS.md)

The **Rules** workspace manages tenant-owned draft versions, historical dry runs, approvals, and alert suppression. [Detection workflow and setup](deploy/DETECTIONS.md)

The **Entity timeline** in alerts and cases shows evidence across configured Defender devices, Entra identities, and CloudTrail principals. [Configure investigation aliases](deploy/INVESTIGATION.md)

The **Compliance** tab generates scoped SOC 2, ISO 27001, PCI DSS, HIPAA and NIST CSF evidence reports and downloads them as HTML. The API also supplies JSON. [Deployment and report scope](deploy/COMPLIANCE.md)

## Release status

The [Stage 4 deployment guide](deploy/GROWTH.md) describes migration, worker sizing, event search, correlation and MSSP grants. The [Stage 3 pilot guide](deploy/PILOT.md) covers the Entra connector, native OIDC gateway, immutable audit archive, deployment jobs and restore drill. Qualify the pilot IdP, Graph tenant and S3 account before a shared production rollout. Audit entries are append-only for the application role in PostgreSQL. The application preserves raw evidence as text when serving it to the console, including numeric values that would otherwise lose precision in a browser.

The [Microsoft 365 audit connector](deploy/M365-AUDIT.md) imports tenant-bound unified audit activity and feeds explicit failed sign-ins into detection.

The [Google Workspace audit connector](deploy/GOOGLE-WORKSPACE-AUDIT.md) polls customer-bound login, Admin, and Drive reports.

The [Okta System Log connector](deploy/OKTA-SYSTEM-LOG.md) polls org-bound audit activity and feeds explicit failed sign-ins into detection.

[Splunk, Wazuh, and CEF ingestion](deploy/SIEM-AND-CEF.md) supports native SIEM pulls and outbound forwarding profiles for endpoint, XDR, and network products.

The [ServiceNow SIR connector](deploy/SERVICENOW-SIR.md) imports domain-bound security incidents as OCSF-based findings.

The [IBM QRadar SOAR connector](deploy/QRADAR-SOAR.md) imports organization-bound incidents as OCSF-based findings.

The [Splunk SOAR connector](deploy/SPLUNK-SOAR.md) imports tenant-bound case containers as OCSF-based findings.

The [Cortex XSOAR connector](deploy/CORTEX-XSOAR.md) imports tenant-bound incidents as OCSF-based findings.

The [IBM QRadar connector](deploy/QRADAR.md) imports domain-bound offenses as OCSF-based findings.

The [Trend Micro Vision One connector](deploy/VISION-ONE.md) imports business-bound Workbench alerts and Observed Attack Techniques as OCSF-based findings.

The [Cortex XDR connector](deploy/CORTEX-XDR.md) imports tenant-bound Cortex XDR 5.x issues as OCSF-based findings.

The [SentinelOne connector](deploy/SENTINELONE.md) imports endpoint threats and site-bound Cloud Detection alerts as OCSF-based findings.

The [CrowdStrike Falcon connector](deploy/FALCON.md) imports tenant-bound Falcon alerts as OCSF-based findings.

The [Microsoft Sentinel connector](deploy/SENTINEL.md) imports Azure workspace incidents and individual alerts as OCSF-based findings.

### MITRE ATT&CK® detection coverage

In Rules, enter up to 16 technique or sub-technique IDs separated by commas or spaces, for example `T1566, T1566.001`. Reviewers see the mapping in each version before publication. For repository rules, use the optional YAML field `attack_techniques: [T1566]`. Give API servers and detection workers the same rules directory in split deployments.

The dashboard heatmap shows mapped and total technique counts per tactic. Select a tactic, filter for mapped or uncovered techniques, then expand a mapped technique to see the active repository and workspace rules behind it. Techniques assigned to multiple tactics appear in each applicable tactic and count once in the overall total. The dashboard counts active repository rules and enabled published rules in the selected workspace. Drafts, rejected versions, superseded versions, and disabled rules are excluded. Counts describe rule configuration across dashboard periods. A mapping alone does not establish that data is arriving or that a rule detects every instance of a technique.

The bundled catalog contains the Enterprise matrix tactic order, technique IDs and names, and tactic memberships from [Enterprise ATT&CK v20.1](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1), excluding revoked and deprecated entries. Parent techniques and sub-techniques are counted separately. See the [upstream license](cmd/omnitrix/attack-LICENSE.txt).

### Asset inventory

Open **Assets → Discover devices** to inspect the persistent endpoint inventory. Use **Refresh devices** to fetch changes since opening the page. Users need asset and event read permission. A workspace administrator can review a device, assign its hostname, owner, optional IP address and criticality, and save. Registration binds the inventory ID to the asset, links the reviewed event if still retained and writes audit records in one transaction. A stale review must be refreshed.

Open the managed asset’s **Device profile** for the source, provider tenant, device ID, inventory UUID, platform, observed hostname, first and last seen times and event count. An observed rename updates the device profile. The administrator's asset label, owner and criticality remain intact. **Edit asset** changes these fields with revision checks. **Related evidence** supports explicit links to events, alerts and cases. The profile’s latest-event link updates independently of these curated links.

Discovery runs on insert for normalized `endpoint.devices` entries except onboarding tests. Provider device IDs are scoped to workspace, connector source and provider tenant. A missing ID produces a provisional case-insensitive hostname record. Renames of provisional records, a newly available ID or a different source may produce separate records. Verify identifiers before registration. Replay of a retained event and repeated devices within one event do not inflate counts. Event time determines the latest observation, with receipt time and event UUID breaking ties. Expiration removes hot evidence links and per-event bookkeeping. Inventory metadata and aggregate counts persist beyond the event retention period.

**Upgrade** — Back up PostgreSQL and apply [migration 055](db/055_device_inventory.sql) after 054 with a maintenance role using `psql -X -v ON_ERROR_STOP=1 -f db/055_device_inventory.sql` outside a wrapping transaction. The trigger covers new arrivals while the migration backfills retained endpoint events in batches. Rerunning the file resumes safely. Prior discovery registrations are associated only where the audited hostname, linked event and provider evidence identify an unambiguous device. Manual assets and expired historical evidence require separate review. The migration adds tables and a trigger, so an application rollback can leave the inventory intact.

[Native MISP threat intelligence](deploy/MISP.md) synchronizes curated indicators and exposes feed health in the console.

## Vulnerability management

Back up the database and apply [migration 056](db/056_vulnerabilities.sql) after migration 055, then [057](db/057_tenable.sql) and [058](db/058_tenable_schedule.sql) before deploying the updated console and API. Open **Investigate → Vulnerabilities**. Asset readers can review findings and history. Users with both asset read and case coordination permissions can record and update findings.

1. Register a managed host in Assets. Choose **Add finding**, select the asset and enter a vulnerability or scanner reference, affected component, title, CVSS base score, known exploitation flag and supporting evidence. Check the proposed owner and set a UTC due date. The owner is a person or team label copied from the asset at creation and can be reassigned independently.
2. Review active findings in descending priority, breaking ties by earliest due date and ID. The score adds rounded CVSS × 6, 20 points for reported exploitation and 5/10/15/20 points for low/medium/high/critical asset importance. Asset importance is read live. The weights are local triage defaults. Urgent means active with a score of at least 80. Overdue means the UTC due date has passed and the record is still active.
3. Use **Update remediation** to move from Open to In progress to Awaiting verification. Record a note on every change. A failed check returns to In progress. A successful check moves to Verified. Use the Verified filter to reopen a regression. Verification is an analyst attestation. Attach the rescan reference in the note. The application does not execute a scan or install patches.
4. Search by component, reference, title, hostname or owner. Filters and totals cover the full matching queue before pagination. A reference and component pair is unique per asset, ignoring case. The detail page links to the asset and preserves the change history. A stale update returns HTTP 409.

The workspace API exposes GET and POST on `/api/v1/tenants/{tenant}/findings` and GET and PATCH on an individual finding. List parameters are `state`, `q` and `after`. PATCH requires the current revision, next state, owner, due date and note. Writes and audit entries commit together. Do not include credentials in notes.

## Behavior analytics

[User and device behavior](deploy/UEBA.md) describes the hourly risk queue, baseline requirements, scoring model, evidence links and deployment steps.

See [deployment checks and signed exports](deploy/DEPLOYMENT.md#deployment-checks) and [pipeline performance](deploy/INGESTION-RELIABILITY.md#pipeline-performance) for release validation and historical latency measurements.

For scanner-backed findings, follow the [Tenable Vulnerability Management setup](deploy/TENABLE.md). The connector handles verification and recurrence from subsequent exports.
