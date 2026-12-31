# Workspace setup

Apply [014_tenant_setup.sql](../db/014_tenant_setup.sql) before starting the upgraded API and workers. Provision the tenant ID and a bootstrap analyst in the protected deployment configuration. Set `tenant_admin: true` on that analyst's membership. Deploy the same bootstrap configuration on every replica.

```json
{
  "tenants": ["example"],
  "memberships": [
    {"tenant": "example", "subject": "your-oidc-subject", "role": "analyst", "tenant_admin": true}
  ]
}
```

## Team roles

Sign in and open **Setup → Team roles**. Add the immutable identity-provider `sub` for each person. Analysts can investigate and update cases. Viewers can inspect alerts, events, and cases. Managed role changes take effect on the next authorized request. Tenant administrators, scoped approvals, document exports, and provider delegations are deployment-managed. The workspace can manage up to 250 additional members. Role changes are audited. Reassign open cases when removing an analyst from the team.

## Connectors

Use **Connectors → Event sources** to search by source or provider and filter by status. Open a card for current delivery and poll metrics, or select **Health history** to inspect retries and missing-data episodes. **MISP feeds** links feed health to the indicator catalog. **Tenable** shows the sync schedule and unresolved asset matches.

Workspace administrators can open **Manage connectors** to register a source or choose **Source inventory** to review its configuration and verification evidence. The inventory loads verification for the selected source. Token rotation and revocation require confirmation.

Open **Connectors** and register a source for the generic webhook, Microsoft Entra, or AWS CloudTrail. Choose a distinct source name and freshness threshold. Enter a reference such as `secret://example/entra-collector` for the secret manager entry where the collector token will live. The reference is metadata for operators and runners. Omnitrix stores the credential digest and shows the generated token once. Store it at the referenced location and mount it as `OMNITRIX_COLLECTOR_TOKEN_FILE` for the Entra or CloudTrail job. Entra also supports `ENTRA_CLIENT_SECRET_FILE`. Provider credentials and job scheduling are configured on the worker host. [Entra job setup](PILOT.md) · [CloudTrail job setup](CLOUDTRAIL.md)

Send telemetry to `POST /api/v1/ingest/events` over HTTPS with the collector token as the bearer credential. Confirm that the source is recent in **Operations**. The workspace supports up to 64 managed sources. Deployment-defined sources appear in the inventory and are managed through the deployment configuration. Setup can edit the reference and freshness threshold, rotate a token, or revoke it. Rotation immediately replaces the prior token. Update the collector with the replacement before resuming delivery. Registration, updates, rotation, and revocation are audited.

## Verify the pipeline

Use **Verify pipeline → Send pipeline test**. This queues a synthetic failed sign-in on the reserved `onboarding-test` source. The standard intake stores it, the detection worker evaluates it, and the failed-sign-in rule produces an ordinary alert. The test panel links to the stored event and alert. Search for **Omnitrix onboarding test** in Events. Repeated requests in the same minute reuse the test event. Send actual telemetry from the configured runner to verify its credentials, provider access, and source freshness.

## Verify a provider connector

In **Setup → Connectors**, choose Entra, CloudTrail, or Defender and follow its provider permission guidance. Register a source and save its one-time collector token in the secret manager. Keep provider credentials on the collector runner. The secret reference in Omnitrix identifies where the runner should obtain its collector token. Configure and start the corresponding runner using the [Entra](PILOT.md), [CloudTrail](CLOUDTRAIL.md), or [Defender](DEFENDER.md) deployment guide.

Run one scheduled poll, then select **Refresh connector verification**. The runner checks provider access by making the actual collection request with its configured credentials. A successful empty poll confirms the polling path, while **Waiting for first event** remains until Omnitrix durably accepts telemetry. A failed poll reports a bounded error category. Cross-check recurring failures and last successful collection in **Operations**. Omnitrix does not start jobs or retrieve provider credentials from the secret reference.

Open **First retained event** to inspect the underlying data. If that event matched a rule, **Alert from first event** opens its alert once detection finishes. If ordinary activity arrives first, **Alert from recent events** opens the latest detected event among the source’s 100 most recently received events. Search **Events** for older evidence. Entity aliases in the deployment configuration can refer to managed collector source names. Use the exact registered source name. The pipeline test in Setup remains available as a separate synthetic check.

## Investigate and close a case

From a connector alert, open the source event or expand **Entity timeline** to review related activity. Select **Open case**, add a disposition and analyst notes, and save. Confirmed and benign dispositions require a note. Review **Activity timeline** for the saved disposition and use **Permanent case link** to reopen the investigation.

## Triage related alerts

Apply [migration 025](../db/025_alert_triage_groups.sql) before upgrading. The **Alerts** queue groups loaded alerts that share an exact source, actor and event class within a 30-minute UTC receipt bucket. When the event has no actor, only alerts from that same stored event are grouped. Expand **related alerts** to investigate individual members, or clear **Group related alerts** to use the flat queue.

**Open case for group** creates one case using the highest-severity selected alert as its opening alert. **Link alerts to case** attaches unassigned group members to the group's existing case. Each action handles up to 50 loaded alerts. Groups already assigned to different cases require individual review. The case **Activity timeline** records the grouping and links to its evidence.

## Pivot through an investigation

Expand **Investigation graph** on a retained event, alert, or case. Select a connected node to inspect its relationships. Use **Open event evidence** to inspect the raw log, or open an alert or case from its graph node. Configured entity nodes tie observed source-specific identities and Defender device IDs to verified aliases. Device names alone do not link observations.

The graph combines the starting event, nearby events within 15 minutes on either side, alerts and their assigned cases, and evidence explicitly linked to the starting case. It marks truncated results and applies the same record permissions as the rest of the console.

## Import and match threat indicators

For scheduled native sync, register [a MISP feed](MISP.md).

Apply [migration 026](../db/026_threat_intelligence.sql) before upgrading. In **Threat intel → Import indicator feed**, give the feed a stable name and upload or paste a JSON array. Each import accepts up to 500 entries.

```json
[
  {"kind":"domain","value":"indicator.example","confidence":80},
  {"kind":"ipv4","value":"203.0.113.77","confidence":90}
]
```

Use `domain`, `ipv4`, `ipv6`, or `sha256` as the kind. Feed and canonical type/value identify an entry, so importing it again updates its confidence and validity. Confidence defaults to 50 and expiry defaults to 30 days. Supply an RFC 3339 `expires_at` to override it, or set `active` to false to withdraw an indicator. Imports apply the entire validated batch together. The catalog accepts uploads and API imports of the same JSON structure.

Omnitrix matches exact DNS query names and client addresses, firewall source and destination addresses, and Defender file SHA-256 values during event processing. Matching ignores expired and withdrawn indicators. It records up to eight matching feeds per observable and opens one threat intelligence alert per matched event. Alerts and the investigation graph retain the observed match even after a feed update. Imports apply to events processed afterward.

## Ingestion quotas and event retention

Apply [migration 022](../db/022_tenant_data_policy.sql). In **Setup → Data policy**, a workspace administrator can view today's UTC usage and choose daily event and byte limits. A zero limit disables that quota. The meter starts after the upgrade and counts each newly accepted collector event once, including successful quarantine replays. Bytes represent the stored raw payload plus the normalized JSON text, excluding request framing and database overhead. Duplicates, rejected records, and the synthetic setup test do not count. If a batch of new records would exceed either limit, its new records and metering changes are rolled back. Intake returns HTTP 429 with a `Retry-After` indicating the next UTC reset. Increasing the quota can allow retries sooner.

Set retention in days to expire processed events by their server receipt time. A zero value disables automatic expiry. A worker archives eligible events in bounded batches before removing their hot copies. Configure the [event archive volume](EVENT-ARCHIVE.md) before enabling expiry. Alert seeds and events explicitly linked to a case are preserved, along with pending events. Unpinned history leaves search and correlation after archiving. Existing evidence links can retrieve archived events. Duplicate detection applies while an event is retained, so replaying expired inputs can ingest them again. Expiry applies to the live event store and its search index. Backups, external audit archives, and exported evidence have their own lifecycles.

Changes record the administrator and before-and-after policy values in the tenant audit stream. Completed archive batches record the event IDs and policy. Restore rehearsals include both policy and daily usage tables.

## SCIM provisioning

Apply [migration 043](../db/043_scim_users.sql). Add one SCIM configuration entry per workspace and deploy the same configuration on every API replica. Generate a unique high-entropy bearer token per workspace, for example with `openssl rand -hex 32`. Put its SHA-256 digest in `token_sha256` and store the raw token in the provisioning provider's secret configuration. Use the production HTTPS origin.

```json
{
  "scim": [
    {
      "tenant": "example",
      "token_sha256": "<64 lowercase hex digits>",
      "default_role": "viewer",
      "role_mapping": {
        "SOC Analyst": "analyst",
        "SOC Observer": "viewer"
      }
    }
  ]
}
```

Set the provider's SCIM base URL to `https://soc.example.com/scim/v2/example`. Map `externalId` to the **immutable subject Omnitrix receives from its sign-in provider**. For OIDC, that is the subject claim from the actual Omnitrix client. Confirm the mapping for that client before enabling provisioning. Map `userName` independently. Email addresses and login names are unsuitable as the subject unless the trusted identity gateway explicitly uses an immutable value there.

Provision a Users resource with the core User schema, `userName`, `externalId`, and `active`. Omnitrix grants no access until `active: true` is set. Supply at most one `roles[].value` from the workspace mapping or configure an explicit default. SCIM maps to Analyst or Viewer. Deployment administrators, manually managed users, and delegated accounts retain separate ownership. To migrate one of those users to SCIM, coordinate removal of the existing membership before provisioning.

GET Users supports pagination and exact-match filters for `userName`, `externalId`, and `id`. POST creates a user. PUT replaces the username and assigned role, PATCH updates activation, username, or roles, and DELETE removes the resource. The external subject stays fixed. Use `PATCH active=false` to suspend access while retaining the SCIM resource. Each protected request resolves the current workspace membership, so deactivation stops new authorized requests from an existing sign-in. Memberships in other workspaces continue independently. Mutations are recorded in the workspace audit trail.

This implementation supports the Users operations above. Provider-specific connector qualification, group provisioning, bulk requests, and general filter expressions remain outside this release. See the [SCIM core schema](https://www.rfc-editor.org/rfc/rfc7643.html) and [SCIM protocol](https://datatracker.ietf.org/doc/html/rfc7644).

## SAML single sign-on

Configure SCIM for the workspace first. Set `OMNITRIX_PUBLIC_ORIGIN` to the external HTTPS origin, then add a SAML entry to the Omnitrix configuration.

```json
{
  "saml": [
    {
      "tenant": "example",
      "idp_entity_id": "https://idp.example.com/metadata",
      "idp_metadata_file": "/run/config/omnitrix/example-idp.xml"
    }
  ]
}
```

Mount the verified IdP metadata as a read-only file on each API replica. The metadata must advertise an HTTPS Redirect SSO endpoint and contain the IdP signing certificate. Update the pinned file and restart the replicas when the provider rotates certificates. Import `https://soc.example.com/auth/saml/example/metadata` into the provider or use that URL as the SP entity ID. Set the ACS URL to `https://soc.example.com/auth/saml/example/acs` using HTTP POST.

Configure the provider to issue a persistent, immutable SAML NameID. Provision the exact NameID value as SCIM `externalId` and use the workspace SCIM role mapping for Analyst or Viewer. Each console request checks the current SCIM membership. SAML sign-in is restricted to the workspace selected at sign-in, and workspace administrators can continue to use the configured administrative identity path.

Start sign-in from the Omnitrix console. Omnitrix validates signed responses against pinned metadata and supports SP-initiated SSO and local sign-out. Provider-initiated sign-in, encrypted assertions, signed AuthnRequests, and federated logout are outside this integration. Qualify the NameID and SCIM mappings with your live provider before rollout.

## Defensive playbook authoring

Apply [migration 044](../db/044_authored_playbooks.sql) and [migration 045](../db/045_multistep_playbooks.sql) before starting the API. Grant the existing `response:request` scope to analysts who can author and request workspace playbooks. Grant `response:review` to independent reviewers.

From a case, open **Response playbooks → New playbook**. Set a name and add ordered case-local steps. Each supported action can appear once, can require a case status and alert severity, and expires after its configured duration of 1 to 60 minutes. Saved definitions are reusable and immutable. A dry run records the selected definition and the current case revision without applying the action. **Request approval** submits that preview with a reason. A different reviewer can approve and execute, reject, or roll back an active run. A conflicting step rolls back this run’s earlier effects in the same database transaction and leaves existing responses in place. The case timeline records the failed step and the rollback. Active actions also expire automatically.

## Scheduled compliance reports

Apply [migration 046](../db/046_compliance_schedules.sql) and run at least one Omnitrix worker. In **Compliance → Report schedules**, users with existing compliance-export access can create, edit, pause, resume, and view runs for daily or weekly SOC 2 and ISO 27001 schedules. Choose a 1–90 day lookback and an optional first run in UTC. Leaving the first run blank on creation queues it for the next worker check. Recurring windows end at their scheduled UTC time.

Workers coordinate through PostgreSQL. After downtime, the worker generates the most recent missed window and resumes the cadence. A transient database failure leaves the window due for retry. Other report-generation failures appear in history. Successful reports are stored as workspace-scoped snapshots with live links to the underlying evidence. The console lists the latest 50 runs per schedule and supports the same HTML export as on-demand reports.

### Private event hunts

Apply [migration 047](../db/047_saved_hunts.sql) after migration 046 before rolling out the new console. From Events, users with event read access can save up to 40 personal filter definitions per workspace and provider. Names are case-insensitive. A fixed UTC interval is limited to seven days. Relative windows recalculate at execution. These are stored searches, not scheduled detection rules. Include the new table in database backups. If reverting the application, leave the additive table in place to preserve saved definitions.

### SOAR automation

Apply [migration 048](../db/048_response_triggers.sql) before updating the app. Case creation checks this table in the same transaction. Keep it during an application rollback. Older versions ignore the triggers. Review the configuration before upgrading again.

Assign response:request to playbook authors and response:review to independent reviewers. Under Automation, test a playbook against a case before enabling a case-open trigger. Each workspace allows one trigger per opening severity. New matching cases queue a request under the trigger owner's identity for 15 minutes. A trigger never approves a request. Removing a trigger leaves existing requests and active runs intact. Use Approvals to reject a request or Execution history to roll back an active run.
## Workspace case deadlines

Apply [migration 070](../db/070_case_sla_settings.sql) to existing databases before deploying the case deadlines console. For the standard localhost Compose deployment, run:

```sh
deploy/compose/local.sh exec -T db psql -X -U postgres -d omnitrix -v ON_ERROR_STOP=1 < db/070_case_sla_settings.sql
```

In **Setup → Case deadlines**, a workspace administrator sets disposition targets in minutes by opening alert severity. Workspaces without a saved policy use deployment values or built-in defaults. Changes apply to newly opened cases and are recorded as `case.sla_policy_updated` in the audit log.
