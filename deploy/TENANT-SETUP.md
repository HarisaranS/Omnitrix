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
