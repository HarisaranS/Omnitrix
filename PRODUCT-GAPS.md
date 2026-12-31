# Omnitrix launch scope and product gaps

The product blueprint describes the core feature set in section 4, non-functional targets in section 5, and milestones in section 18. The engineering release plan covers tenant isolation, durable ingestion, the analyst workflow, external identity and audit storage, and scale. [Engineering release plan](ENGINEERING.md)

## Enterprise acceptance review · 23 December 2026

Use the [blueprint](BLUEPRINT.md#4-core-feature-set) as the target and the tables below for release decisions. A feature passing locally still needs qualification against the deployment it will serve.

| Priority | Implemented and testable | What would close the gap |
| --- | --- | --- |
| Release gate · reliability | [Mixed workload results](deploy/LOAD-RESULTS.md) and an isolated 24-hour fixture | Reconcile the entire run, check latency over time, then repeat with representative tenant skew, data volumes and independent hosts. A 50 events/s soak cannot establish the blueprint’s million-event throughput or availability targets. |
| Release gate · operations | Local failover drills, backup recovery, SSO and retention integrations | Demonstrate recovery time and data loss bounds in the pilot. Test real sign-in and deprovisioning, connector permissions, locked retention, restore and evidence verification. Record operator sign-off. |
| Core · assets | Users with asset and event read access can inspect **Assets → Discover devices**. Administrators can register a named endpoint with owner and criticality. Registration binds the inventory ID and links retained evidence in an audited transaction. | Reconcile stable provider IDs against an authoritative inventory before inferring device identity, ownership or criticality. |
| Core · vulnerabilities | Asset-linked findings, risk ordering, assignment, deadlines, verification, reopening and audited history. Scheduled Tenable VM imports with retry health, audited asset matching and rescan verification. | Additional scanner integrations, bulk remediation and policy-based exception approval. |
| Core · analytics | [Behavior profiles](deploy/UEBA.md), managed sequences, ATT&CK coverage and IOC matching | Evaluate false positives and missed detections on labeled incidents. Expand provider mappings and validate rule portability. |
| Core · response | Approved local case holds and priority reviews with rollback, plus ticket integrations | Implement and test provider-specific containment, approval expiry, recovery after partial failure and verified reversal in a sandbox. |
| Enterprise · governance | Workspace quotas and retention, evidence exports and schedules for SOC 2, ISO 27001, PCI DSS, HIPAA and NIST CSF | Add source-specific retention and regional placement controls. Validate reports with auditors. Evidence generation alone does not establish certification. |

### Device discovery boundaries

[Continuous discovery](README.md#asset-inventory) maintains a durable inventory from normalized endpoint devices. Each workspace, source, provider tenant and provider device ID has its own identity. Devices without IDs use provisional hostnames. The inventory persists after event archival. Ownership and criticality require administrator review. Cross-source identity reconciliation and external CMDB enrichment remain open.

## Modern SOC capabilities

| Capability | Omnitrix today | Remaining launch work |
| --- | --- | --- |
| Tenant administration | Guided team roles, workspace-scoped SAML sign-in and SCIM Users provisioning, managed connector credentials and secret references, and evidence-linked pipeline tests | Qualify SAML and SCIM mappings with live providers and add provider job deployment. |
| Connector operations | Microsoft Entra, AWS CloudTrail, and Microsoft Defender for Endpoint connectors, Windows Security and Linux journald connectors, an outbound Syslog gateway for OpenSSH, FortiGate traffic, BIND 9 DNS policy logs, and FortiMail phishing rejects, authenticated batch intake, source freshness, lag and health history, missing-data alerts, and failed-record replay | Historical ingestion and detection p95 trends are available by source. High-throughput CloudTrail delivery still needs qualification. |
| Search and investigation | Tenant-scoped event search and an evidence-linked Defender, Entra, and CloudTrail timeline using verified device and identity aliases, an investigation graph, and a workspace asset inventory with ownership, criticality and evidence links | Add broader entity enrichment, query controls for large tenants, and measured latency under concurrent ingestion. |
| Detection engineering | Repository rules and tenant-managed versions with historical previews, independent publication approval, suppression, alert activity by rule version and source, MITRE ATT&CK® tactic heatmap with active rule drill-downs, and threat indicator matching with scheduled MISP sync, plus managed ordered event sequences with thresholds, workspace-managed identity and device aliases with evidence-backed suggestions, historical previews, approval and linked evidence | Add richer sequence conditions. |
| Case handling and response | Grouped alert triage, case disposition, evidence references, audited assignments and handoffs, SLA deadlines, in-app and Slack escalation, Jira issue creation and two-way status and comment sync, approval-gated response with rollback, investigation checklists with analyst ownership, and a unified activity timeline | Add additional ticketing providers and validate forensic custody with operators. |
| Analyst assistance and evidence | Read-only case summaries with analyst feedback, linked sequence evidence, and citations, plus scoped audit log review and scheduled SOC 2, ISO 27001, PCI DSS, HIPAA and NIST CSF evidence exports | Expand evidence coverage and validate the reports with pilot operators and auditors. |
| Deployment and operations | Local failover and quorum fixtures, automated encrypted PostgreSQL backups, restore and upgrade rehearsal, OIDC gateway configuration, and S3 Object Lock integration | Verify deployment in independent failure domains, exercise live identity and retention, and publish measured recovery and throughput results. |

- Microsoft Sentinel documents connector health events and operator monitoring. Omnitrix now shows when telemetry first arrives or stops arriving and whether detection work is accumulating. [Microsoft Sentinel connector health](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health)
- Elastic Security presents detection, investigation, and response in a shared workflow. Google Security Operations emphasizes normalized telemetry, investigation, and orchestration. These capabilities support prioritizing source coverage and cross-source investigation. [Elastic Security](https://www.elastic.co/docs/solutions/security) · [Google Security Operations](https://docs.cloud.google.com/chronicle/docs/secops/secops-overview)
- Splunk Enterprise Security documents entity risk aggregation for alerting. Omnitrix scores source-qualified users and devices against a 28-day baseline. Calibrate the model against representative data before using it for automated decisions. [Splunk risk-based alerting](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.7/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security)

## Connector coverage

| Connector family | Shipped coverage | Remaining blueprint scope |
| --- | --- | --- |
| Cloud | AWS CloudTrail management-event polling | High-volume CloudTrail delivery, Azure activity logs, and Google Cloud audit logs |
| Identity and collaboration | Microsoft Entra sign-in logs, Microsoft 365 unified audit feed polling, Google Workspace Reports API audit polling, Okta System Log polling, and FortiMail phishing reject Syslog | Broader email gateway verdicts and vendor coverage |
| Endpoint and operating system | Microsoft Defender for Endpoint alerts, native CrowdStrike Falcon alerts, native SentinelOne threats and Cloud Detection alerts, native Cortex XDR 5.x issues, native Trend Micro Vision One Workbench alerts and Observed Attack Techniques, Windows Security event 4625, Linux journald OpenSSH messages, and CEF forwarding profiles for CrowdStrike, SentinelOne, Cortex XDR, and Trend Micro | Broader endpoint event coverage |
| Network | Outbound Syslog with OpenSSH, FortiGate traffic, and BIND 9 QNAME policy blocks | Additional firewall and resolver formats and broader DNS query telemetry |
| Applications and existing platforms | Splunk saved-search, Wazuh v5 findings, Microsoft Sentinel incidents and individual alerts, native IBM QRadar offenses, native Cortex XSOAR 8 incidents, native Splunk SOAR case containers, native IBM QRadar SOAR incidents, and native ServiceNow Security Incident Response incidents, HTTPS batch intake, CEF forwarding profiles, and Slack and Jira case integrations | Additional external SOAR connectors and customer-operated connector deployment |

Cloud connectors require live provider qualification before a shared production rollout. Local fixture coverage verifies pipeline behavior independently of provider deployment. Register outbound host and network collectors with workspace-specific credentials. Extend coverage through the same validated intake, durable buffering, and evidence workflow. [Syslog setup](deploy/SYSLOG-GATEWAY.md) · [Connector onboarding](deploy/TENANT-SETUP.md)

## Blueprint status

Use the connector matrix for feed coverage and the tables below to track capability and release work. The dashboard reports observed alert activity by rule version and source for the selected period.

| Blueprint area | What remains |
| --- | --- |
| Assets and detections | Authoritative CMDB synchronization and cross-provider identity reconciliation, deeper ATT&CK mapping of provider rules, richer cross-event rules, behavioral tuning, and additional threat-intelligence feeds |
| Analyst workflow | Additional dashboard widget types |
| SOAR and Copilot | More approval-gated response integrations and playbook actions, read-only investigative tools, and measured analyst-confirmed triage quality |
| Compliance and reporting | Additional evidence templates and auditor validation of the alert-to-disposition lifecycle measurements |
| Administration and APIs | Live SCIM and SAML provider qualification, deployable customer connector jobs, MSSP branding, explicit data residency controls, and the blueprint's extensibility interfaces |
| Enterprise qualification | Production throughput and latency measurements, independent failure-domain recovery, live provider qualification, and external compliance assessments |

## Phase acceptance

The delivery sequence in [ENGINEERING.md](ENGINEERING.md) governs release acceptance. These rows distinguish the locally exercised capabilities from the evidence required to close out each blueprint phase.

| Blueprint phase | Current capability | Remaining acceptance work |
| --- | --- | --- |
| 0 · Design | OCSF normalization, bounded PostgreSQL intake and search, versioned rules, and deployment profiles are documented | Finalize customer entitlements and provider choices alongside the pilot workload. |
| 1 · Foundation | The local browser and database suites exercise authenticated intake, deduplication, detection, evidence search, and case creation | Qualify the selected live providers and benchmark representative event sizes, tenant skew, retention, and analyst concurrency. |
| 2 · Core SOC | Correlation, case ownership and disposition, response approvals, Copilot citations, and linked compliance exports have local coverage. Dashboards report sampled event-to-alert detection and opening-alert-to-disposition timing. | Run the full workflow using the pilot identity provider, live telemetry and response integrations. Have operators validate the measurements and review reports. |
| 3 · Enterprise readiness | The repository includes tenant isolation, delegated access, encrypted backup and restore, local failover fixtures, retention settings, offline evidence verification, and locally exercised SAML sign-in with SCIM deprovisioning | Validate independent failure domains, external retention, and recovery targets in the deployment topology. Qualify SAML and SCIM with the live identity provider and obtain external platform audit evidence. |
| 4 · Differentiation | Threat-intelligence matching, analyst feedback, and configurable team dashboards have local coverage | Establish labeled Copilot evaluation data and accuracy targets, qualify provider integrations, and implement the remaining distribution and industry reporting features. |

## Single-workspace workflow review

The workspace notes `product.txt` and `soc-as-a-service.txt` prioritize a complete ingest-to-disposition path within one deployment. Sections 20.2 and 21.3 of the full product blueprint add evidence continuity, assigned investigation tasks, and a case record that remains usable after resolution. The engineering plan gives the first release a bounded scope: authenticated intake, durable processing, versioned detection, and analyst disposition.

| Internal workflow | Local acceptance path | Remaining validation or development |
| --- | --- | --- |
| Source onboarding and intake | Register a collector, verify permission failure and recovery, ingest a first event, and confirm normalization, search, and detection. The browser suite exercises CloudTrail and connector fixtures. | Live provider credentials, deployment and connector permission validation. |
| Detection and triage | Preview a rule, independently approve it, ingest a matching sequence, open grouped alerts and pivot to the exact events. | Wider detection content and baseline tuning with operator-reviewed incidents. |
| Investigation through resolution | Open a case, assign and complete investigation tasks, link underlying sequence evidence in the timeline and graph, cite it in the case summary, and file a structured closure report with the audited disposition. | Operational validation of forensic custody and retention policies. |
| Response and reporting | Review a defensive playbook, apply it with approval, verify rollback, and open event, case, and audit links from compliance exports. | Pilot validation of authorized provider response actions, export review by operators and auditors, and live scheduled delivery. |
| Operational recovery | Restore case and task data into an isolated local database and verify the persisted records. | Pilot recovery targets, external audit retention, and load measurements against the chosen deployment topology. |

## Console coverage and frontend completion

The workspace navigation is capability-scoped. The review below maps console surfaces to shipped backend workflows and identifies what still needs product or backend work before a frontend can support the full blueprint.

| Surface | Current console workflow | Remaining work |
| --- | --- | --- |
| Sign-in | Start workspace SAML sign-in, return to linked evidence, recover from sign-in errors, and sign out | Qualify with the production identity provider. |
| Alerts, cases, events, and assets | Group alerts, filter alert severity and case severity, status, and assignment before pagination, open and close queue details by keyboard, search and pivot to evidence, explore entity timelines and the investigation graph, assign cases and tasks, file closure reports, and inspect custody | Measure filtered queue latency at pilot volume and validate keyboard-only investigations with analysts. Validate observed hostnames against authoritative device inventory. |
| Rules and threat intelligence | Edit and dry-run rule versions, publish through review, inspect MITRE ATT&CK tactic and rule coverage, import indicators, and monitor MISP | Broader correlation conditions and operator tuning of behavior profiles remain open. |
| Dashboard, operations, and setup | Inspect ingestion and detection with a saved workspace widget layout, onboard collectors and team members, inspect health and lag, and replay failed records | Named team presets and defaults are available. New widget types need additional product scope. Customer-operated connector deployment requires orchestration support. |
| Case response and reporting | Author case-local multi-step playbooks with status and severity conditions, preview and request approval, then inspect execution and rollback, link Slack and Jira activity, and generate or schedule linked SOC 2 and ISO 27001 reports and review saved runs | External playbook actions and additional frameworks require supported backend models and APIs. |
| Auditor handoff | Download the signed case export and trust material, verify the downloadable verifier before opening, run it offline, and save or preview the verification receipt | Validate the handoff with independent auditors and the deployment’s trusted key distribution process. |

### Queue priority

Alert and case rows show the score and let analysts expand its factors. Severity contributes 20, 40, 60, or 80 points. An active case gains 10 points when its SLA deadline is within one hour or 15 once overdue. An active priority review adds 5 points. Closed cases retain the severity contribution. Linked alerts use case factors only when the analyst has case-read access.

The queues support newest-first and highest-priority ordering, with SLA filters applied before pagination. Priority sorting shows individual alerts in rank order. Pagination keeps the first page’s reference time for deadline calculations. Refresh to evaluate deadlines at the current time. Case rows and accessible linked alerts show the current owner and deadline. The case detail can open assignment or focus the disposition field.

### Frontend verification

Run the full workflow with the migrated local database and production console build. Set `OMNITRIX_BROWSER` to `chromium`, `firefox`, or `webkit`. Chromium is the default. CI runs the entire workflow in all three engines with a separate database for each. The sweep loads Alerts, Notifications, Cases, Events, Assets, Rules, Setup, Dashboards, Threat Intel, Operations, and Compliance at 1280, 390, and 320 pixels. It checks that each page opens, its data request succeeds where applicable, the active tab is identified, and the document fits the viewport. It also exercises keyboard skip navigation, evidence pivots with focus restoration, Viewer and delegated MSSP navigation, the handling of a denied audit evidence link, the schedule editor at 320 pixels, and retry after an unavailable case queue.

The workflow tests exercise sign-in, connector onboarding, event search, detection review, case disposition and response approvals, returning from an evidence pivot by keyboard focus, opening scheduled compliance reports, downloading compliance HTML, uploading and retrieving case evidence, and verifying evidence in the console-hosted and downloadable offline verifiers. Production identity providers, independent auditor handoff, and analyst usability at pilot volume remain release checks.

## Release verification

### Incident response targets

| Published workflow | Omnitrix acceptance check |
| --- | --- |
| Incident ownership, severity, escalation and post-incident review in [Microsoft Defender](https://learn.microsoft.com/en-us/defender-xdr/plan-incident-response) | Exercise an alert-to-disposition handoff with the pilot identity provider and confirm the case deadline and escalation with the receiving analyst. |
| Query, timeline, evidence and case continuity in [Elastic Security](https://www.elastic.co/docs/solutions/security/investigate) | Follow a detection to its opening event, related evidence, and closure report. Verify these links still work after backup and restore. |
| Risk findings and grouped investigations in [Splunk Enterprise Security](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.4/detections/create-finding-based-detections-in-splunk-enterprise-security) | Replay labeled pilot alerts, assess the grouping and priority ordering with analysts, and record false positives and missed detections. |

Microsoft's SOC workflow assigns service-level expectations to SOC managers. NIST calls for response prioritization by impact, scope, urgency, and available resources. Omnitrix supports severity-based disposition targets in **Setup → Case deadlines**. Workspace administrators can save targets without restarting the deployment. Case creation records the applied policy revision and deadline. Changes to the policy are available in the workspace audit log. [Microsoft Defender incident workflow](https://learn.microsoft.com/en-us/defender-xdr/plan-incident-response) · [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

For a small deployment, validate setup, routine analyst work, and backup recovery on the supported single-environment topology. For a large deployment, additionally measure ingestion throughput, search latency, backpressure, recovery time and recovery point with concurrent tenants and independent failure domains. Verify tenant isolation, restricted provider access, evidence provenance, and least-privilege access for both sizes. Live Entra, OIDC, SAML, SCIM, and S3 retention require the corresponding pilot environment.

The isolated local Stage 4 fixture passed with 20 concurrent readers. It accepted 30,000 events in 59.83 seconds and 180,000 in 119.96 seconds. All 21,000 expected alerts were created. The p95 was 211 ms for steady detection, 210 ms for burst detection, 73 ms for event search, 19 ms for alert reads, and 11 ms for case detail. The fixture used one workspace on local PostgreSQL.
