# Compliance evidence exports

The Compliance tab generates tenant-scoped SOC 2, ISO/IEC 27001, PCI DSS, HIPAA and NIST CSF evidence reports. Download HTML from the console for a shareable copy with absolute links to case details, source events and audit records. Links reopen Omnitrix and require the same tenant and resource authorization, including after native OIDC sign-in.

## Upgrade and access

Apply the migration after the Copilot migration. Apply the [identity failover migration](HA.md) before starting the current release. This migration assigns stable public evidence IDs to existing audit rows and creates lookup indexes. Schedule a maintenance window for the audit table rewrite on populated databases.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/006_compliance.sql
```

Set `"compliance_exports": true` on an existing direct analyst or viewer membership for the intended tenant. It grants report and audit reference access in that tenant. Reports also require case, alert, and event read permissions. The audit detail endpoint exposes record metadata and keeps the private audit details column out of the application role's read privileges. Report generation and audit record reads are themselves audited.

For existing installations on migration 048, apply [049](../db/049_compliance_frameworks.sql), [050](../db/050_audit_log.sql) and [051](../db/051_audit_action.sql) in order before upgrading all API and worker replicas. Run 050 and 051 outside transactions because they build indexes concurrently. Migration 049 replaces two checks under a short lock timeout. Retry during a quiet period if the lock cannot be acquired. Keep the expanded constraints during a rollback. Pause schedules for the three new frameworks before reverting workers. Earlier versions cannot generate these reports.

## Report scope

| Framework | Selected mappings |
| --- | --- |
| SOC 2 Trust Services Criteria | CC7.2 monitoring, CC7.3 event evaluation, CC7.4 response activity |
| ISO/IEC 27001:2022 Annex A | A.8.16 monitoring, A.5.25 event assessment, A.5.26 incident response, A.8.15 logging |
| PCI DSS v4.0.1 | 10.4 alert samples, 10.4.3 investigation cases, 12.10.5 response actions |
| HIPAA Security Rule | §164.308(a)(1)(ii)(D) review samples, §164.308(a)(6)(ii) incident handling, §164.312(b) recorded activity |
| NIST CSF 2.0 | DE.AE-02 event analysis, RS.MA-02 case triage, RS.AN-06 investigation records |

These mappings are a starting point for audit evidence collection. The report does not assess control design or effectiveness and does not replace an attestation, certification audit, or Statement of Applicability. [AICPA Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022?Jid=CppDev20110217) · [ISO guidance on Annex A](https://committee.iso.org/files/live/sites/jtc1sc27/files/resources/ISO-IECJTC1-SC27-WG1_N3297_Auditing%20Practices%20Note%20-%20Annex%20A.pdf)

The report samples the most recent 50 records per mapping and flags truncation. Monitoring uses alert generation time. Assessment uses the latest case update and current stored case state. Audit sections use audit creation time and the mapped action types. Empty sections show no matching evidence. The data is read in a consistent PostgreSQL snapshot. Raw event payloads, case notes, and free-form audit details are excluded. The linked records remain subject to normal permissions and retention.

For automation, send a JSON object to `POST /api/v1/tenants/{tenant}/compliance/reports`. Set `framework` to `soc2`, `iso27001`, `pcidss`, `hipaa` or `nistcsf` and either set `days` from 1 through 90 or provide RFC3339 `from` and `to` timestamps for a window up to 90 days. Explicit windows include the start and exclude the end. Add `?download=1` for a JSON attachment. JSON links are origin-relative.

## Operator review

The control selector filters the display only. HTML files contain every mapped section, including empty sections and truncation notices. Treat downloads as sensitive. An operator must verify scope, applicability, completeness and review frequency before relying on a sample. A workspace can contain systems outside the regulated environment. These exports do not establish certification or compliance.

The **Audit log** view uses `GET /api/v1/tenants/{tenant}/compliance/audit`. It requires the same permissions as generating a report. Choose 1, 7 or 30 days and optionally filter by exact actor or exact action. Up to 25 rows are returned in descending timestamp and evidence ID order. Use the returned `next` as `after` with the same filters. This is a rolling view, so old records can leave the window. Each successful search logs the count and window without saving filter text. Links open individual records with separate access checks.

Review the [PCI SSC document library](https://www.pcisecuritystandards.org/document_library/), [HHS audit protocol](https://www.hhs.gov/hipaa/for-professionals/compliance-enforcement/audit/protocol/index.html) and [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29) with the responsible auditor.
