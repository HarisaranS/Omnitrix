# Ingestion health and safe replay

Apply [015_ingestion_reliability.sql](../db/015_ingestion_reliability.sql) before starting the upgraded API and workers. Run at least one instance in `all` or `worker` mode to monitor sources and expire old records.

## Health and lag

**Operations** shows the latest live event for each configured source and its ingestion lag. Lag is the receipt time minus the event's reported time. Negative values indicate that the source clock appears ahead. Recent receipt, lag, and detection backlog describe different stages. A late-arriving event can be fresh in Operations while still reporting high ingestion lag.

Use the source and health filters to search across the workspace, then open a source's health history or performance view. The summary covers the workspace while the source list shows 20 matches at a time.

Health history records changes in collector poll status, retry attempts, and error categories. Unchanged reports refresh the current status without creating another entry. The worker checks missing data every 15 seconds and opens one Operations alert per source when its freshness threshold elapses. A newly observed source has one threshold interval to start sending. Fresh live intake closes an active alert on the next sweep. Revoking a managed collector ends its active monitoring episode. Health history is retained for 30 days.

## Failed records and replay

Authenticated intake records rejected for invalid content or conflicting event IDs appear in **Operations → Failed records**. Retryable request failures such as a full pipeline return an error to the collector for retry. Quarantine does not record rejected credentials or malformed HTTP request bodies. Exact repeated rejected records reuse the same queue entry. The queue keeps up to 1,000 entries per tenant for seven days. Intake reports `quarantine_status: "capacity"` for failures it cannot retain.

Analysts can filter failure metadata by source, event ID, and record status. Tenant setup administrators can review retained invalid payloads and submit a corrected intake record. Payloads can contain sensitive material. Payload review and successful replay are audited. If the body was omitted, replay requires a previously captured event ID and a new corrected record. The original tenant, source, and valid event ID are preserved, and the source must be active. Conflicting IDs remain visible for diagnosis and cannot overwrite stored events.

Replay uses the standard intake validation and deduplication rules. It commits the replay receipt alongside the event, clears the quarantined body, and links to the accepted evidence. Repeating a completed replay returns the same evidence ID. Replayed events can produce detections while live-source health and ingestion lag continue to reflect actual collector traffic.

## Pipeline performance

Open **Operations → Performance** for all sources or **View trends** on one source. Switch between 24 rolling hourly periods and seven rolling daily periods. Select a bar with a pointer or keyboard for exact period counts. All time boundaries are based on receipt time, inclusive at the start and exclusive at the end.

The workspace-scoped `GET /api/v1/tenants/{tenant}/operations/performance` endpoint requires `operations:read`. Optional parameters are `range=24h|7d` and an exact `source`. Reads are audited. Each period measures its latest 500 retained events. A limited flag identifies truncated samples. Null denotes no usable measurements. The three p95 calculations use different populations.

* Ingestion lag measures event timestamp to receipt. Replays and future timestamps are excluded and counted separately.
* Detection processing measures receipt to the initial worker's processing timestamp. Pending events are counted separately. Asynchronous behavior assessments may finish later.
* Alert latency measures receipt to the earliest high or critical alert anchored to each sampled event. A period misses the target when its p95 reaches or exceeds the configured threshold. Events without qualifying alerts do not contribute.

Set `alert_target_seconds` in the application configuration across replicas. The default is 60 seconds. Values from 1 through 86400 are supported and zero restores the default. This comparison is informational and does not trigger paging or change case SLAs. Samples can be biased during bursts. Use the [engineering acceptance plan](../ENGINEERING.md) for full-load certification.
