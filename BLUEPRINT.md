# Enterprise SOC Platform — Product & Engineering Blueprint

A unified, customizable Security Operations Center (SOC) platform designed to scale from small businesses to large enterprises.

## Part A: Enterprise SOC Platform (Core Platform)

## 1. Vision & Product Thesis

Build a single SOC platform core that scales via **modular licensing tiers** rather than separate codebases — small companies get a lightweight, affordable, guided experience; large enterprises get full depth, customization, and scale. The platform unifies SIEM (log collection/correlation), SOAR (automated response), Threat Intelligence, Vulnerability Management, and Compliance reporting into one pane of glass.

**Core differentiators:**

- Single tenant-aware core, tiered by feature flags and resource limits — not forked products.
- Open detection-rule format (Sigma-compatible) so customers aren’t locked in.
- Usage-based and seat-based pricing options for SMB vs enterprise.
- Built-in compliance templates (SOC 2, ISO 27001, PCI-DSS, HIPAA, GDPR).

## 2. Target Segments & Tiering

| Tier | Target | Data volume | Key traits |
| --- | --- | --- | --- |
| Starter | <100 employees | up to 5GB/day logs | Guided onboarding, prebuilt detections, managed-detection add-on, simplified UI |
| Growth | 100–1000 employees | up to 100GB/day | Custom detection rules, SOAR playbooks, multi-cloud ingestion, RBAC |
| Enterprise | 1000+ employees | 100GB–10TB+/day | Multi-tenant MSSP mode, custom data retention, on-prem/air-gapped deploy, dedicated threat intel feeds, advanced UEBA, custom SLAs |

Customization strategy: all tiers share the same ingestion/detection/response engine; differences are enforced via configuration (index sharding limits, rule-pack entitlements, seat counts) — never a different code path.

## 3. Core Architecture

### 3.1 High-Level Layers

1. **Ingestion Layer** — agents, syslog, cloud API pollers, API-based connectors (EDR, firewalls, cloud providers, SaaS apps).
2. **Processing Pipeline** — parsing/normalization (ECS schema), enrichment (GeoIP, threat intel, asset context), correlation engine.
3. **Storage Layer** — hot/warm/cold tiered storage (search-optimized hot tier, cheap object storage cold tier).
4. **Detection Engine** — rule-based (Sigma/YARA), statistical/UEBA anomaly detection, ML-based scoring.
5. **Response Layer (SOAR)** — playbook automation, case management, ticketing integration.
6. **Presentation Layer** — dashboards, alert triage UI, reporting, multi-tenant admin console.
7. **Platform Services** — auth/SSO, RBAC, audit logging, billing/metering, API gateway.

### 3.2 Suggested Tech Stack

- **Ingestion:** Fluent Bit / Vector agents, Kafka (or Redpanda) as the ingestion backbone for durability and backpressure handling.
- **Processing:** Stream processors (Kafka Streams or Flink) for real-time parsing/enrichment.
- **Storage:** OpenSearch or ClickHouse for hot search tier; S3-compatible object storage for cold/archive tier; Parquet format for cost efficiency.
- **Detection:** Sigma rule engine; correlation via a rules engine (e.g., a CEP engine) plus a feature store for ML scoring.
- **SOAR:** Workflow engine (Temporal or a custom DAG executor) for playbook execution with retries/audit trails.
- **Frontend:** React + TypeScript, component library per your design system, WebSocket/streaming for live alert feeds.
- **Backend services:** Go or Java for high-throughput ingestion/processing paths; Python for detection/ML authoring tooling.
- **Auth:** OIDC/SAML SSO, SCIM provisioning, fine-grained RBAC/ABAC.
- **Deployment:** Kubernetes-native, Helm charts, supporting SaaS multi-tenant, single-tenant VPC, and on-prem/air-gapped installs from one artifact set.

### 3.3 Multi-Tenancy Model

- Logical tenant isolation by default (shared infra, namespaced indices/topics) for Starter/Growth.
- Dedicated-infra tenancy (separate clusters/VPC) available as an Enterprise add-on.
- Per-tenant encryption keys (envelope encryption via KMS) regardless of isolation model.

## 4. Core Feature Set

### 4.1 Data Ingestion & Asset Discovery

- Pre-built connectors: AWS/Azure/GCP logs, M365/Google Workspace, EDR (CrowdStrike, Defender, SentinelOne), firewalls, identity providers (Okta/Entra ID), DNS, email gateways.
- Auto asset inventory and criticality tagging.
- Schema normalization to Elastic Common Schema (ECS) or OCSF for vendor-agnostic correlation.

### 4.2 Detection & Analytics

- Sigma-compatible rule library, versioned and community-shareable.
- Correlation rules across multiple log sources (e.g., failed logins + impossible travel + privilege escalation).
- UEBA: baseline normal behavior per user/host, flag deviations.
- MITRE ATT&CK mapping for every detection, with coverage heatmap.
- Threat intelligence feed integration (commercial + open feeds like OTX, MISP) with automatic IOC matching.

### 4.3 Alert Triage & Case Management

- Unified alert queue with severity scoring, deduplication, and alert fatigue reduction (grouping related alerts into cases).
- Investigation workspace: timeline view, entity graph (user/host/IP relationships), one-click pivot to raw logs.
- Analyst notes, chain-of-custody logging for forensic integrity.

### 4.4 SOAR / Automated Response

- No-code/low-code playbook builder (trigger → conditions → actions).
- Prebuilt playbooks: isolate host, disable user account, block IP at firewall, force password reset, open ticket.
- Approval gates for high-impact actions (human-in-the-loop for Starter tier by default; full automation configurable for Enterprise).

### 4.5 Compliance & Reporting

- Prebuilt report templates mapped to SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST CSF.
- Automated evidence collection and audit trail export.
- Scheduled executive dashboards (risk posture trends, MTTD/MTTR metrics).

### 4.6 Administration & Customization

- Custom dashboards and widgets per team/tenant.
- Configurable retention policies per data source.
- White-labeling for MSSPs serving multiple end-customers.
- Full REST/GraphQL API and webhook support for extensibility.

## 5. Non-Functional Requirements

| Area | Requirement |
| --- | --- |
| Scalability | Horizontally scalable ingestion (millions of events/sec at enterprise scale) |
| Availability | 99.9% (Starter/Growth), 99.99% SLA option (Enterprise) |
| Latency | Sub-60-second alert generation from log ingestion for high-severity rules |
| Security | Encryption at rest/in transit, FIPS 140-2 option, SOC 2 Type II for the platform itself |
| Data residency | Region-pinned storage for GDPR/data sovereignty needs |
| Extensibility | Plugin architecture for custom connectors and detection modules |

## 6. Key Metrics to Design Around

- MTTD (Mean Time to Detect) and MTTR (Mean Time to Respond) — surfaced on every dashboard.
- Alert-to-case conversion rate (measures noise reduction effectiveness).
- Detection coverage against MITRE ATT&CK.
- Cost per GB ingested (critical for tiered pricing viability).

## 7. Suggested Build Roadmap

**Phase 1 — Foundation (0–3 months)**

- Ingestion pipeline + 5–10 core connectors, basic normalization, hot-tier storage, simple rule-based detection, basic alert UI.

**Phase 2 — Core SOC Capability (3–6 months)**

- Correlation engine, case management, MITRE mapping, SOAR playbook v1, RBAC/SSO, compliance report templates.

**Phase 3 — Enterprise Readiness (6–9 months)**

- Multi-tenancy/MSSP mode, UEBA/ML scoring, dedicated-infra deploys, advanced retention tiering, white-labeling.

**Phase 4 — Differentiation (9–12 months)**

- Threat intel marketplace, community detection-rule sharing, advanced automation (full SOAR autonomy options), industry-specific compliance packs.

## 8. Competitive Landscape (for positioning)

Key players to benchmark against: Splunk, Microsoft Sentinel, IBM QRadar, Elastic Security, Wazuh (open-source), Exabeam, Chronicle/Google SecOps. Your wedge is typically: lower cost of entry for SMB, faster time-to-value via guided setup, and avoiding the “enterprise-only” complexity tax that alienates smaller teams.

## 9. Open Questions to Resolve Early

- Build vs. buy for the detection engine core (Sigma-based open engines vs. proprietary).
- SaaS-only, hybrid, or must-support full air-gapped on-prem from day one (heavily affects architecture).
- Pricing model: per-GB ingested, per-endpoint, per-seat, or hybrid.
- In-house threat intel curation vs. reselling commercial feeds.

## 10. Updated Competitive Landscape (researched)

### 10.1 AI-Agent SOC Pattern (reference architecture)

A pattern worth adopting from modern AI-native SOC tooling, before designing your own:

- Single-process, zero-dependency deploy: Python/FastAPI plus SQLite in WAL mode, vanilla-JS SPA, no Docker, Node, or database server required. Optimized for a fast single-box install, trading away horizontal scalability.
- Aggregator, not a collector: it does not ingest raw logs itself; it pulls from Wazuh (HIDS/XDR), Grafana/Prometheus/Loki (metrics and logs), open-appsec (WAF), and Snort (IDS), then correlates and layers AI triage, forecasting, and response on top.
- AI SOC Agent Harness plus a multi-agent Council: durable AI runs, seven built-in playbooks, parallel agent swarms, subagents, actor and critic self-verification loops, and a six-seat multi-model debate council with weighted consensus voting before a verdict is reached.
- **AI-defense sublayer**: a dedicated layer defending the AI agents themselves from prompt injection and adversarial telemetry, using taint tracking, agent fingerprinting, honeytokens and tarpits, circuit breakers, and a tamper-evident audit log.
- Human-in-the-loop response: every containment action such as blocking an IP, isolating a host, or disabling an account is proposed by AI, approved by a human, executed with a time limit, and automatically rolled back unless extended.
- Takeaway: bringing your own detection sources and adding an AI correlation, triage, and response layer on top is a legitimate and currently differentiated architecture, especially against legacy SIEMs. The weak points to improve on: single-node SQLite will not scale to large enterprise log volumes, and depending on Wazuh, Grafana, and Snort already being deployed caps its reach as a standalone SIEM replacement. Your platform should keep the native ingestion depth of a Splunk, Sentinel, or Elastic while adding this kind of AI-agent layer, rather than choosing one pattern over the other.

### 10.2 Market map (as of late 2026)

| Product | Category | Model | Strength | Watch-out |
| --- | --- | --- | --- | --- |
| Splunk Enterprise Security | SIEM plus SOAR | Commercial, per-GB | Mature ecosystem, deep correlation | Expensive at scale |
| Microsoft Sentinel | Cloud-native SIEM and SOAR | Commercial, pay-per-GB | Deep Azure and M365 integration, built-in SOAR | Cost scales fast outside Azure-native sources |
| Elastic Security | SIEM and XDR | Open core plus commercial tiers | Strong search performance, security and observability convergence | Advanced features behind paid tiers |
| Wazuh | Open-source SIEM and XDR | Free, Apache 2.0 | No licensing cost, very large community, strong FIM and compliance mappings | Needs an experienced team to operate; weaker out-of-box SOAR and UEBA versus commercial suites |
| CrowdStrike Falcon Next-Gen SIEM and Palo Alto Cortex XSIAM | AI-native XDR and SIEM | Commercial | Heavy AI-driven automation, strong endpoint telemetry | Vendor lock-in, premium pricing |
| TheHive plus Cortex | Open-source IR and case management | Free | Good alert triage and case management building block | Manual configuration, not a full SIEM |

Industry commentary in 2026 repeatedly notes that SIEM and XDR are converging: modern SIEM platforms have absorbed UEBA and SOAR capability, while XDR platforms have expanded past endpoints into identity, email, and cloud telemetry. This converged, AI-assisted posture is the bar your platform needs to clear, both for the Starter tier, where you compete with Wazuh and open-source tools on cost, and for the Enterprise tier, where you compete with Sentinel, Splunk, and XSIAM on depth and automation.

## Part B: SOC Copilot (AI Agent Layer)

## 11. SOC Copilot — AI Agent Layer

This is the layer that differentiates a modern platform from a legacy SIEM, modeled on patterns proven out by modern AI-native SOC copilots such as Microsoft Sentinel Copilot and Palo Alto Cortex XSIAM.

### 11.1 Capabilities to build, in order of priority

1. **AI triage assistant** — for every incident, auto-generate a verdict (malicious / suspicious / benign / noise), a confidence score, a plain-language rationale, and a MITRE ATT&CK technique mapping. This alone removes most alert-fatigue pain for small teams.
2. **Read-only investigative tool-use loop** — the AI can query your own data store (events, asset inventory, vulnerability data, identity logs) through a bounded, audited set of tools, but cannot take action directly. Cap tool calls per turn and log every call.
3. **Case-closure reports** — auto-drafted what-happened / impact / root-cause / remediation / recommendation summaries filed to the case record.
4. **Attack forecasting** — pattern detection across scanning-to-exploitation sequences, credential-stuffing acceleration, and exposure-plus-attack correlation, with likelihood scores and suggested pre-emptive action.
5. **Approval-gated automated response (SOAR)** — the AI proposes a containment action (isolate host, disable account, block IP); a human approves; the action executes with a time limit and automatic rollback unless extended.
6. **Multi-agent deliberation for high-stakes verdicts** — optional, for Enterprise tier: route a contested or high-severity case through several specialist “seats” (e.g., triage lead, forensic hunter, threat-intel analyst, response planner, a deliberate false-positive skeptic) and combine their verdicts via weighted consensus before presenting a final recommendation to the analyst.
7. **Measured AI quality** — track analyst-confirmed dispositions against AI verdicts over time; report precision, recall, a confusion matrix, drift alerts, and per-model/per-rule accuracy so trust in automation is earned, not assumed.

### 11.2 Guardrails this layer must have from day one

- **Treat all ingested telemetry as untrusted input.** Logs and alerts can contain attacker-planted text aimed at the AI itself (prompt injection via log fields, user-agent strings, hostnames, etc.). Sanitize/encode before passing to any LLM call, and never let tool outputs alter the agent’s permission set.
- **Hard tool-call budgets and allow-lists.** The AI’s read tools and the (separate, rarer) action tools should be two distinct, explicitly scoped sets; no tool call should be able to escalate its own privileges.
- **No destructive or evidence-destroying actions, ever, without multi-party approval.** Maintain a non-negotiable command/action denylist (stop security tooling, delete logs, modify audit trails, open reverse shells) that cannot be approved around.
- **Immutable, tamper-evident audit log.** Hash-chain (e.g., HMAC) every proposal, approval, execution, and rollback so the audit trail itself can’t be silently edited.
- **Model-agnostic provider abstraction.** Support multiple LLM providers/models with automatic fallback (cost, latency, and availability diversification), and benchmark models against your own labeled historical incidents before trusting them in production triage.
- **Self-undoing containments.** Every automated action should carry a TTL and a default rollback, with one-click extend/undo for analysts — this bounds the blast radius of any AI mistake.

### 11.3 Build vs. integrate decision

You do not need to train your own foundation model. Build a thin, well-instrumented orchestration layer (tool-calling loop, guardrail middleware, playbook templates, consensus/voting logic) on top of any OpenAI-compatible completions API (Anthropic, OpenAI, local vLLM/Ollama deployments for air-gapped customers, etc.). This keeps you flexible across customer compliance requirements (some enterprise/government customers will require fully on-prem/local models).

## 12. Core Data Model

Design around these primary entities from day one; every tier shares the schema, only limits/retention differ.

| Entity | Key fields | Notes |
| --- | --- | --- |
| Tenant | id, name, tier, region, retention\_policy, encryption\_key\_ref | Root of all isolation |
| Asset | id, tenant\_id, hostname, ip, criticality, owner, tags, source\_system | Auto-discovered + manually tagged |
| Event (normalized) | id, tenant\_id, timestamp, source, event\_type, raw\_payload\_ref, ecs\_fields (actor, target, action, outcome) | Append-only, partitioned by time + tenant |
| Detection Rule | id, tenant\_id/global, sigma\_yaml, mitre\_techniques, severity, status, version | Versioned, Sigma-compatible |
| Incident/Case | id, tenant\_id, severity, status, assigned\_to, sla\_deadline, priority\_score, mitre\_techniques, linked\_events\[\] | One case per correlated cluster |
| Alert | id, incident\_id, rule\_id, triggered\_at, ai\_verdict, ai\_confidence | Many alerts roll into one incident |
| Playbook | id, tenant\_id/global, trigger\_conditions, steps\[\], approval\_required | SOAR automation definitions |
| Response Action | id, incident\_id, action\_type, status, approved\_by, executed\_at, ttl, rollback\_at | Full audit trail per action |
| User/Role | id, tenant\_id, role, mfa\_enabled, sso\_subject | RBAC/ABAC source of truth |
| Audit Log Entry | id, tenant\_id, actor, action, prev\_hash, hash | Hash-chained, append-only |
| Threat Intel IOC | id, value, type, source\_feed, confidence, first\_seen, last\_seen | Deduplicated across feeds |
| Compliance Control | id, framework (SOC2/ISO27001/PCI/HIPAA), control\_id, status, evidence\_refs\[\] | Maps to automated evidence collection |

## 13. API Design Principles

- **REST + GraphQL hybrid**: REST for stable, high-traffic ingestion/query endpoints; GraphQL for flexible dashboard/reporting queries that vary by tenant customization.
- **Streaming for live data**: Server-Sent Events or WebSockets for live alert feeds, AI investigation streaming, and dashboard auto-refresh (avoid polling at enterprise scale).
- **Versioned and tenant-scoped**: `/api/v1/{tenant}/...` or header-based tenant resolution; never trust tenant ID from the client body alone — derive it from the authenticated session.
- **Idempotent ingestion endpoint**: `POST /api/v1/ingest/events` with a bearer token and idempotency keys, so retries from flaky agents never duplicate events.
- **Webhook-first for integrations**: inbound webhooks for SaaS/cloud alert sources (Grafana, ticketing systems), outbound webhooks for customer-side automation.
- **Full API coverage of the UI**: every action available in the console must be reachable via API, so MSSPs and large enterprises can automate around your platform rather than being boxed into the UI.

## 14. Security & Compliance Architecture (of the platform itself)

Your SOC platform will itself be a high-value target and a compliance-relevant system, so hold it to the standard you’re selling to customers.

- **Secrets**: envelope encryption (KMS-backed) for all tenant credentials, API keys, and integration secrets; never log secrets; rotate regularly; one encryption key per tenant where feasible.
- **Identity**: OIDC/SAML SSO, SCIM for user provisioning/deprovisioning, mandatory MFA for admin roles, fine-grained RBAC/ABAC (admin / analyst / read-only / MSSP-delegated).
- **Network**: private networking between services by default, mTLS between internal microservices, WAF in front of public endpoints, rate limiting on all ingestion and auth endpoints.
- **Data residency**: region-pinned storage per tenant for GDPR/data sovereignty; support EU, US, and other regions as separate deployment zones for Enterprise customers.
- **Your own compliance posture**: pursue SOC 2 Type II and ISO 27001 for the platform itself early — this is often a hard requirement before enterprise prospects will even evaluate a SOC vendor.
- **Pen testing and red-teaming**: schedule regular third-party penetration tests, and consider continuous automated adversarial testing against your own AI agent layer (prompt-injection fuzzing, tool-call abuse attempts) given the AI layer is itself an attack surface.
- **Command safety**: if you offer SSH/API-based remote response actions, maintain a hard denylist of destructive commands (stop security tooling, delete logs/evidence, modify audit trails, open shells) that can never be approved around, and default all new remote targets to read-only until explicitly enabled.

## 15. DevOps, Deployment & Operations

- **Deployment modes to support**: multi-tenant SaaS (default, lowest cost of entry), dedicated single-tenant cloud (VPC), and on-prem/air-gapped (for government, defense, and highly regulated customers) — all from one Kubernetes/Helm artifact set, not separate codebases.
- **CI/CD**: trunk-based development, automated test suites (unit, integration, and detection-rule backtesting) gating every merge; canary/blue-green rollouts for the ingestion pipeline given its uptime sensitivity.
- **Pre-deploy self-check**: run an automated self-check against a copy of the live schema/data before every deploy, and auto-rollback on failure — this is cheap insurance against a bad migration taking down detection coverage.
- **Observability of your own platform**: metrics, logs, and traces for every service (ironic but essential: you are building an observability/security product and must dogfood one internally); on-call rotation and runbooks for ingestion-pipeline incidents, since any downtime there is a detection gap for customers.
- **Backup & disaster recovery**: automated, encrypted, tested backups (daily minimum) of case data, detection rules, and configuration; documented RTO/RPO targets per tier (tighter for Enterprise SLAs); backups stored outside the primary infrastructure blast radius.
- **Scaling playbook**: define concrete ingestion-rate thresholds that trigger infra scale-out (Kafka partition counts, OpenSearch/ClickHouse shard counts) so Starter-to-Enterprise growth doesn’t require re-architecture.

## 16. Team & Organization to Build This

| Function | Early-stage headcount | Responsibility |
| --- | --- | --- |
| Platform/Backend engineers | 3–5 | Ingestion pipeline, storage, detection engine, API |
| Frontend engineers | 2–3 | Dashboards, alert triage UI, admin console |
| ML/AI engineers | 2–3 | AI triage, UEBA, forecasting, agent orchestration, guardrails |
| Detection engineers / security researchers | 2–4 | Sigma rule authoring, MITRE mapping, threat-intel curation |
| DevOps/SRE | 1–2 | CI/CD, multi-tenant infra, on-call, scaling |
| Security engineer (platform security) | 1–2 | Your own SOC 2/ISO 27001 posture, pen testing, secrets management |
| Product manager | 1 | Tier definition, roadmap, customer feedback loop |
| Compliance/GRC specialist | 1 | Compliance report templates, audit support |
| Customer-facing: solutions engineers / support | 2–4 (scales with customers) | Onboarding, connector troubleshooting, tuning detections per customer |

A lean MVP team of 10–15 can deliver Phase 1–2 of the roadmap below; Enterprise-readiness (Phase 3–4) typically needs 25–40+ people including a dedicated security-research/detection-engineering function, which is the hardest skill set to hire and the biggest long-term moat.

## 17. Pricing & Cost Model Considerations

- **Per-GB-ingested pricing** (industry standard for Splunk/Sentinel) is well understood by buyers but penalizes customers with noisy/verbose log sources and creates a strong incentive for customers to under-log; consider capping or offering per-endpoint/per-seat alternatives for SMB tier to avoid bill-shock churn.
- **Per-endpoint or per-seat pricing** suits the Starter tier (predictable cost, easy to sell against Wazuh’s “free but you pay in engineering time” pitch: lead with total-cost-of-ownership, not list price).
- **Hybrid model for Growth/Enterprise**: a platform base fee plus metered ingestion beyond an included allowance, plus optional paid add-ons (dedicated infra, premium threat-intel feeds, managed detection/response service, white-labeling for MSSPs).
- **Cost-to-serve must be modeled explicitly**: hot-tier storage, LLM API costs for the AI layer (track token usage per customer; implement a daily/monthly token budget with graceful fallback to cheaper models), and support headcount all scale with ingestion volume — build internal dashboards for cost-per-GB and cost-per-tenant from day one so pricing stays profitable as you scale down-market to SMBs.

## 18. Detailed Build Roadmap with Milestones

**Phase 0 — Design (weeks 1–4)**

- Finalize ECS/OCSF normalization schema, tiering/entitlement model, and build-vs-integrate decisions (detection engine, SOAR engine, LLM provider abstraction).

**Phase 1 — Foundation (months 1–3)**

- Ingestion pipeline (Kafka + 5–10 connectors: cloud providers, EDR, identity, firewall), hot-tier storage, basic Sigma-based detection, simple alert UI, single-tenant deploy working end-to-end.
- Milestone: ingest, detect, and display a real attack scenario (e.g., brute force + impossible travel) within a working demo environment.

**Phase 2 — Core SOC Capability (months 3–6)**

- Correlation engine, case management, MITRE ATT&CK mapping, AI triage assistant v1, SOAR playbook v1 with human approval, RBAC/SSO, compliance report templates (SOC 2 / ISO 27001 starter packs).
- Milestone: first paying Starter-tier design partners live in production.

**Phase 3 — Enterprise Readiness (months 6–9)**

- Multi-tenancy/MSSP mode, UEBA/ML anomaly scoring, dedicated-infra and on-prem/air-gapped deploy options, advanced retention tiering, white-labeling, full audit-log hash-chaining, platform SOC 2 Type II audit kicked off.
- Milestone: first Enterprise-tier contract signed with a dedicated-infra or on-prem requirement satisfied.

**Phase 4 — Differentiation (months 9–12+)**

- Threat-intel marketplace, community/shareable detection-rule packs, multi-agent AI council for high-stakes verdicts, measured AI-quality dashboards (precision/recall/drift against analyst dispositions), industry-specific compliance packs (HIPAA, PCI-DSS, FedRAMP track if targeting government).
- Milestone: demonstrable AI-triage accuracy metrics strong enough to be a core sales differentiator, not just a feature checkbox.

## 19. Immediate Next Steps

1. Lock the normalization schema (ECS or OCSF) and the detection-rule format (Sigma) — these are the hardest things to change later.
2. Stand up a working ingestion-to-alert pipeline for 2–3 real log sources before building any UI polish.
3. Decide your AI-provider abstraction (multi-model, with local/on-prem model support) before building the agent harness, since retrofitting provider flexibility later is costly.
4. Recruit 1–2 detection engineers early — the quality of your out-of-box detections is what separates a credible SOC product from a log viewer.
5. Start the SOC 2 Type II clock on your own infrastructure as soon as you have paying customers; enterprise sales cycles will stall without it.

## 20. Internal System Architecture (Complete)

This is the full internal architecture the platform is built on: one pipeline, eight layers, shared by Part A (the core platform) and Part B (SOC Copilot).

*Diagram: Eight layers carry data from raw log to approved response (internal architecture · 8 layers, ingestion to response)*

### 20.1 Layer-by-layer detail

**1. Ingestion Layer** — lightweight agents (Fluent Bit/Vector) on endpoints and servers, syslog receivers, scheduled cloud API pollers (AWS/Azure/GCP), and a generic authenticated webhook intake (`POST /api/v1/ingest/events`) for anything without a prebuilt connector. Every event gets an idempotency key at the edge so agent retries never duplicate data. This layer never writes directly to storage — it only publishes onto the stream backbone, which keeps ingestion stateless and horizontally scalable.

**2. Stream Backbone** — Kafka or Redpanda as the durable buffer between ingestion and everything downstream. Tenants get logically separated topics (shared cluster for Starter/Growth, dedicated cluster for Enterprise). This layer absorbs ingestion spikes without data loss and lets processing consumers scale independently of ingestion volume.

**3. Processing & Enrichment** — stream processors (Kafka Streams or Flink) that parse raw payloads into the normalized schema (ECS or OCSF, see section 12’s data model), then enrich each event with GeoIP, threat-intel IOC matches, and asset/criticality context pulled from the asset inventory. Enrichment failures never block the pipeline — an event that can’t be enriched still reaches storage, flagged as partially enriched.

**4. Storage Layer** — a hot, search-optimized tier (OpenSearch or ClickHouse) holding recent, queryable data for real-time detection and investigation, and a cold tier (S3-compatible object storage, Parquet format) for cheap long-term retention and compliance evidence. Retention windows per tier are tenant-configurable (see section 3.3’s multi-tenancy model and section 2’s tiering table).

**5. Detection & Correlation Engine** — runs Sigma/YARA-based rules continuously against the hot tier, maintains UEBA behavioral baselines per user/host, and applies ML-based anomaly scoring. Rule matches and anomalies are correlated into incidents (one case per related cluster of alerts, per the Incident/Case entity in section 12), each mapped to MITRE ATT&CK techniques.

**6. SOC Copilot — AI Agent Layer (Part B)** — the orchestration layer detailed in section 11: a bounded, audited tool-calling loop that reads incident and asset data to produce triage verdicts, confidence scores, and closure reports; an attack-forecasting model; and a guardrail/approval-gate sublayer that stands between any AI-proposed action and the response layer below it. Nothing in this layer can act on infrastructure directly — it only ever proposes.

**7. SOAR / Response Layer** — executes playbooks (human-authored or AI-proposed-and-approved): isolate a host, disable an account, block an IP, open a ticket. Every action runs through connectors to EDR/identity/cloud providers, carries a time-to-live, and self-rolls-back unless an analyst extends it. Every proposal, approval, execution, and rollback is written to the hash-chained audit log (section 12’s Audit Log Entry, section 14’s security architecture).

**8. Presentation & Platform Services** — the layer customers touch: dashboards, the alert-triage and case-management UI, the full REST/GraphQL API (section 13), and the cross-cutting platform services every other layer depends on — authentication/SSO, RBAC, multi-tenant admin, and billing/metering.

### 20.2 Data flow walkthrough (a single event, end to end)

1. An EDR agent emits a raw alert → it lands on the ingestion layer and is published to its tenant’s Kafka topic.
2. A stream processor normalizes it to ECS, enriches it with asset criticality and a threat-intel IOC match, and writes it to the hot storage tier.
3. The detection engine’s correlation rules match it against a related failed-login event from five minutes earlier → an incident is created and mapped to a MITRE technique.
4. The SOC Copilot picks up the new incident through its read-only tool loop, produces a verdict (“suspicious, confidence 0.82”) and a MITRE-mapped rationale, and proposes a containment action.
5. An analyst sees the proposal in the triage UI, approves it in one click.
6. The SOAR layer executes the approved action through the identity-provider connector (disable the account), starts a one-hour rollback timer, and writes every step to the hash-chained audit log.
7. The case, its evidence, and the AI’s closure report are all queryable later through the API and surfaced in compliance reporting.

### 20.3 Why this layering holds across tiers

Every tier (Starter/Growth/Enterprise, section 2) runs the same eight layers end to end — what changes between tiers is resource allocation (shared vs. dedicated Kafka clusters and storage shards), feature entitlements (which detection packs, which SOAR automation level, whether layer 6 runs single-agent triage or the multi-agent council), and deployment topology (multi-tenant SaaS, dedicated VPC, or on-prem/air-gapped, section 15). No tier ever runs a different pipeline — this is what keeps the platform a single product rather than a family of forks.
