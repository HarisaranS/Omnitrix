# Ingestion health and safe replay

Apply [015_ingestion_reliability.sql](../db/015_ingestion_reliability.sql) before starting the upgraded API and workers. Run at least one instance in `all` or `worker` mode to monitor sources and expire old records.

## Health and lag

**Operations** shows the latest live event for each configured source and its ingestion lag. Lag is the receipt time minus the event's reported time. Negative values indicate that the source clock appears ahead. Recent receipt, lag, and detection backlog describe different stages. A late-arriving event can be fresh in Operations while still reporting high ingestion lag.

Health history records changes in collector poll status, retry attempts, and error categories. Unchanged reports refresh the current status without creating another entry. The worker checks missing data every 15 seconds and opens one Operations alert per source when its freshness threshold elapses. A newly observed source has one threshold interval to start sending. Fresh live intake closes an active alert on the next sweep. Revoking a managed collector ends its active monitoring episode. Health history is retained for 30 days.

## Failed records and replay

Authenticated intake records rejected for invalid content or conflicting event IDs appear in **Operations → Failed records**. Retryable request failures such as a full pipeline return an error to the collector for retry. Quarantine does not record rejected credentials or malformed HTTP request bodies. Exact repeated rejected records reuse the same queue entry. The queue keeps up to 1,000 entries per tenant for seven days. Intake reports `quarantine_status: "capacity"` for failures it cannot retain.

Analysts can see failure metadata. Tenant setup administrators can review retained invalid payloads and submit a corrected intake record. Payloads can contain sensitive material. Payload review and successful replay are audited. Missing or oversized bodies require the operator to supply a new corrected record. The original tenant, source, and valid event ID are preserved, and the source must be active. Conflicting IDs remain visible for diagnosis and cannot overwrite stored events.

Replay uses the standard intake validation and deduplication rules. It commits the replay receipt alongside the event, clears the quarantined body, and links to the accepted evidence. Repeating a completed replay returns the same evidence ID. Replayed events can produce detections while live-source health and ingestion lag continue to reflect actual collector traffic.
