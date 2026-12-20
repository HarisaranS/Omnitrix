# Compliance evidence exports

The Compliance tab generates tenant-scoped SOC 2 and ISO/IEC 27001 evidence reports. Download HTML from the console for a shareable copy with absolute links to case details, source events and audit records. Links reopen Omnitrix and require the same tenant and resource authorization, including after native OIDC sign-in.

## Upgrade and access

Apply the migration after the Copilot migration. Apply the [identity failover migration](HA.md) before starting the current release. This migration assigns stable public evidence IDs to existing audit rows and creates lookup indexes. Schedule a maintenance window for the audit table rewrite on populated databases.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/006_compliance.sql
```

Set `"compliance_exports": true` on an existing direct analyst or viewer membership for the intended tenant. It grants report and audit reference access in that tenant. Reports also require case, alert, and event read permissions. The audit detail endpoint exposes record metadata and keeps the private audit details column out of the application role's read privileges. Report generation and audit record reads are themselves audited.

## Report scope

| Framework | Selected mappings |
| --- | --- |
| SOC 2 Trust Services Criteria | CC7.2 monitoring, CC7.3 event evaluation, CC7.4 response activity |
| ISO/IEC 27001:2022 Annex A | A.8.16 monitoring, A.5.25 event assessment, A.5.26 incident response, A.8.15 logging |

These mappings are a starting point for audit evidence collection. The report does not assess control design or effectiveness and does not replace an attestation, certification audit, or Statement of Applicability. [AICPA Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022?Jid=CppDev20110217) · [ISO guidance on Annex A](https://committee.iso.org/files/live/sites/jtc1sc27/files/resources/ISO-IECJTC1-SC27-WG1_N3297_Auditing%20Practices%20Note%20-%20Annex%20A.pdf)

The report samples the most recent 50 records per mapping and flags truncation. Monitoring uses alert generation time. Assessment uses the latest case update and current stored case state. Audit sections use audit creation time and the mapped action types. Empty sections show no matching evidence. The data is read in a consistent PostgreSQL snapshot. Raw event payloads, case notes, and free-form audit details are excluded. The linked records remain subject to normal permissions and retention.

For automation, send a JSON object to `POST /api/v1/tenants/{tenant}/compliance/reports`. Set `framework` to `soc2` or `iso27001` and either set `days` from 1 through 90 or provide RFC3339 `from` and `to` timestamps for a window up to 90 days. Explicit windows include the start and exclude the end. Add `?download=1` for a JSON attachment. JSON links are origin-relative.
