# Omnitrix launch scope and product gaps

The expanded product blueprint identifies the launch baseline in section 21.10, the operating screens in section 22, and the acceptance tests in section 23. The engineering release plan covers tenant isolation, durable ingestion, the analyst workflow, external identity and audit storage, and scale. [Engineering release plan](ENGINEERING.md)

## Modern SOC capabilities

| Capability | Omnitrix today | Remaining launch work |
| --- | --- | --- |
| Tenant administration | Guided team roles, managed connector credentials and secret references, and evidence-linked pipeline tests | Add automated identity provisioning and provider job deployment. |
| Connector operations | Microsoft Entra, AWS CloudTrail, and Microsoft Defender for Endpoint connectors, Windows Security and Linux journald connectors, an outbound Syslog gateway for OpenSSH, FortiGate traffic, BIND 9 DNS policy logs, and FortiMail phishing rejects, authenticated batch intake, source freshness, lag and health history, missing-data alerts, and failed-record replay | Add high-throughput CloudTrail delivery and historical lag trends. |
| Search and investigation | Tenant-scoped event search and an evidence-linked Defender, Entra, and CloudTrail timeline using verified device and identity aliases | Add entity graph pivots, query controls for large tenants, and measured latency under concurrent ingestion. |
| Detection engineering | Repository rules and tenant-managed versions with historical previews, independent publication approval, and suppression | Add detection coverage reporting and richer cross-event conditions. |
| Case handling and response | Case disposition, evidence references, audited assignments and handoffs, SLA deadlines, in-app and Slack escalation, Jira issue creation and two-way status and comment sync, approval-gated response with rollback, and a unified activity timeline | Add richer evidence collection workflows and additional ticketing providers. |
| Analyst assistance and evidence | Read-only case summaries with analyst feedback and citations, plus scoped SOC 2 and ISO 27001 evidence exports | Expand evidence coverage and validate the reports with pilot operators and auditors. |
| Deployment and operations | Local failover and quorum fixtures, automated encrypted PostgreSQL backups, restore and upgrade rehearsal, OIDC gateway configuration, and S3 Object Lock integration | Verify deployment in independent failure domains, exercise live identity and retention, and publish measured recovery and throughput results. |

- Microsoft Sentinel documents connector health events and operator monitoring. Omnitrix now shows when telemetry first arrives or stops arriving and whether detection work is accumulating. [Microsoft Sentinel connector health](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health)
- Elastic Security presents detection, investigation, and response in a shared workflow. Google Security Operations emphasizes normalized telemetry, investigation, and orchestration. These capabilities support prioritizing source coverage and cross-source investigation. [Elastic Security](https://www.elastic.co/docs/solutions/security) · [Google Security Operations](https://docs.cloud.google.com/chronicle/docs/secops/secops-overview)
- Splunk Enterprise Security documents entity risk aggregation for alerting. Omnitrix currently correlates related events with case evidence and would need a separately validated entity and risk model for this workflow. [Splunk risk-based alerting](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.7/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security)

## Connector coverage

| Connector family | Shipped coverage | Remaining blueprint scope |
| --- | --- | --- |
| Cloud | AWS CloudTrail management-event polling | High-volume CloudTrail delivery, Azure activity logs, and Google Cloud audit logs |
| Identity and collaboration | Microsoft Entra sign-in logs, Microsoft 365 unified audit feed polling, Google Workspace Reports API audit polling, Okta System Log polling, and FortiMail phishing reject Syslog | Broader email gateway verdicts and vendor coverage |
| Endpoint and operating system | Microsoft Defender for Endpoint alerts, native CrowdStrike Falcon alerts, native SentinelOne threats and Cloud Detection alerts, native Cortex XDR 5.x issues, native Trend Micro Vision One Workbench alerts and Observed Attack Techniques, Windows Security event 4625, Linux journald OpenSSH messages, and CEF forwarding profiles for CrowdStrike, SentinelOne, Cortex XDR, and Trend Micro | Broader endpoint event coverage |
| Network | Outbound Syslog with OpenSSH, FortiGate traffic, and BIND 9 QNAME policy blocks | Additional firewall and resolver formats and broader DNS query telemetry |
| Applications and existing platforms | Splunk saved-search, Wazuh v5 findings, Microsoft Sentinel incidents and individual alerts, native IBM QRadar offenses, native Cortex XSOAR 8 incidents, native Splunk SOAR case containers, native IBM QRadar SOAR incidents, and native ServiceNow Security Incident Response incidents, HTTPS batch intake, CEF forwarding profiles, and Slack and Jira case integrations | Additional external SOAR connectors and customer-operated connector deployment |

Cloud connectors require live provider qualification before a shared production rollout. Local fixture coverage verifies pipeline behavior independently of provider deployment. Register outbound host and network collectors with workspace-specific credentials. Extend coverage through the same validated intake, durable buffering, and evidence workflow. [Syslog setup](deploy/SYSLOG-GATEWAY.md) · [Connector onboarding](deploy/TENANT-SETUP.md)

## Release verification

For a small deployment, validate setup, routine analyst work, and backup recovery on the supported single-environment topology. For a large deployment, additionally measure ingestion throughput, search latency, backpressure, recovery time and recovery point with concurrent tenants and independent failure domains. Verify tenant isolation, restricted provider access, evidence provenance, and least-privilege access for both sizes. Live Entra, OIDC, and S3 retention require the corresponding pilot environment.
