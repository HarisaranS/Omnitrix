# Omnitrix engineering review

The first production release should support one complete analyst workflow. An authenticated collector submits events, the platform normalizes and persists them, a versioned rule generates an alert, and an analyst investigates the underlying events and records a case disposition. Start with a generic HTTPS collector, one identity source selected with a pilot customer, and synthetic fixtures for repeatable validation.

## Changes to the blueprint

| Blueprint gap | Engineering decision |
| --- | --- |
| Shared production tenancy precedes isolation testing | Introduce tenant identity, authorization and audit in the first implementation. Require isolation tests before any shared pilot. Add delegated MSSP access later with explicit tenant membership and independently audited delegation. |
| ECS and OCSF alternate throughout the design | Use a versioned OCSF mapping for normalized telemetry, with separate ingestion metadata and raw evidence references. Preserve source identifiers and publish a compatibility policy for schema changes. |
| Several competing storage and pipeline options | Start with Go, PostgreSQL, React and TypeScript. Use PostgreSQL for metadata and a durable bounded intake queue during the pilot. Qualify Kafka and ClickHouse for higher-volume profiles through workload tests before committing to their rollout. Keep the event envelope, rule semantics and analyst API consistent across deployments. |
| End-to-end deduplication is assumed | Acknowledge only after durable acceptance. Scope idempotency to tenant and source. Detect key reuse with different content. Expect at-least-once processing and make event, alert and case mutations idempotent. |
| Detection execution and search are coupled | Evaluate supported rules against normalized events. Define supported Sigma operators and reject unsupported constructs at publication. Version rule execution and make event-time windows, late arrivals and replay behavior explicit before shipping correlation. |
| AI confidence and reversible response are assumed | Make Copilot an optional read-only assistant with evidence references and analyst feedback. For later defensive containment, use typed actions, authorization tied to an exact target and approval, and explicit reconciliation for failed or unsafe reversals. Keep the model outside execution. |
| Availability, scale and compliance are listed as capabilities | Treat them as targets pending measured performance, restore drills and operational evidence. Separate compliance evidence exports from claims about the platform's own attestations. |

## Tenancy and security

- Resolve the active tenant from authenticated membership or the collector credential. Use tenant-scoped foreign keys and database row-level security as defense in depth. Run application queries with a restricted database role.
- Carry tenant scope through background jobs, caches, exports, object references and streaming subscriptions. Test all of those paths with two tenants and overlapping source identifiers. Only server-side policy may grant cross-tenant access.
- Enforce entitlements and resource limits at both HTTP and worker boundaries. Isolate queues or schedule fairly so a tenant's backlog cannot starve others. Keep baseline identity, authorization and auditing available in every profile.
- Use an external identity provider for human authentication and independently rotatable credentials for collectors. Use managed secret storage and redact credentials from operational telemetry.
- Record actor, tenant, resource and outcome for security-sensitive operations. Restrict audit access, ship to a separately controlled durable sink, and verify export and retention. Version retention policies and test deletion and legal-hold behavior against both live and archived data.
- Bound request size, record count, parser work, concurrency and query time. Persist per-record outcomes for partial batches. Surface ingestion lag, rejected records, rule failures and dead-letter backlog to operators.
- Use parameterized queries, typed event validation and text-safe rendering of telemetry. Gate releases on dependency, secret and image scanning, migration verification and signed artifacts.
- Run AI tools under the analyst's tenant-scoped permissions. Treat telemetry as untrusted input. Validate structured output, bound data access, and require explicit model-provider configuration per deployment.

## Deployment profiles

| Profile | Starting scope | Expansion |
| --- | --- | --- |
| Starter | Guided collector setup, curated rules, alert queue, case workflow, preset dashboards and bounded retention | Add integrations based on onboarding and incident data |
| Growth | Custom versioned rule packs, role assignments, saved views, retention policies and quotas | Add correlation and approved defensive playbooks |
| Enterprise | Dedicated or shared infrastructure selected by isolation requirements, explicit regional placement, delegated administration and scoped exports | Qualify high-volume, multi-region and offline deployments separately |

Use the same API and event contracts across profiles. Version configuration and apply it server-side. Begin with REST, bounded cursor pagination, and an event detail view that links directly from alerts and cases. Introduce streaming updates with reconnect and replay handling after the analyst workflow is stable.

## Performance and launch gates

At decimal units, 5 GB/day at 1 KB per event averages about 58 events/s, 100 GB/day about 1,157 events/s, and 10 TB/day about 116,000 events/s. Millions of events per second would be a separate load profile. Record event size distribution, sustained and burst rates, tenant skew, rule counts, retention, analyst concurrency, and storage replication when reporting any benchmark.

| Metric | Initial pilot target |
| --- | --- |
| Ingestion | 100 events/s sustained, 500 events/s for a 10-minute burst at 1 KB median event size |
| Detection | Under 60 seconds p95 from durable intake to high-severity alert availability, measured during steady and burst traffic |
| Analyst workflow | Under 500 ms p95 API latency for alert queue and case details with 20 concurrent analyst sessions |
| Durability | Zero missing acknowledged events in a worker restart test and zero duplicate alerts from replayed batches |
| Isolation and restoration | All cross-tenant denial tests pass. Perform a restore drill and record recovery time and data loss before accepting production traffic |

These are proposed acceptance targets. Measure them on documented infrastructure with representative rules and query workloads, then adjust with pilot feedback. Run larger profiles with query traffic, replay and degraded dependencies active. Track cost per ingested GB, queue lag, and detection processing time by profile.

## Delivery sequence

1. **Foundation.** Establish identity, tenant scope and audit. Implement the collector contract, durable intake, schema validation and replay. Put a synthetic batch through the pipeline in CI.
2. **Analyst workflow.** Run a small supported Sigma rule set with versioned test fixtures. Ship the alert queue, event detail, and case disposition workflow. Verify restart recovery, cross-tenant authorization and measured pilot targets.
3. **Production pilot.** Add the first pilot connector, expiry and retention jobs, operational dashboards and alerts, backup and restore, and upgrade and rollback drills. Open access after the release gates pass.
4. **Growth and Enterprise.** Qualify streaming ingestion and search storage at higher volume. Add investigation correlation, scoped MSSP delegation, regional and dedicated deployments, and enterprise identity integrations as customer requirements are confirmed. Validate air-gapped operations independently.
5. **Optional automation.** Add read-only Copilot with labeled evaluation data and measured analyst acceptance. Introduce typed, approval-gated defensive actions with durable state and an operator reconciliation workflow. Add compliance exports and advanced analytics as evidence and operational needs warrant.

The implementation priority is stages 1 and 2. Select the first pilot identity connector, region, retention window and representative workload with the pilot customer before fixing their production defaults.
