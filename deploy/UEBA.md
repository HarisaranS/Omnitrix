# User and device behavior

Apply [migration 052](../db/052_behavior.sql), [migration 053](../db/053_event_lookups.sql) and [migration 054](../db/054_consolidate_event_indexes.sql) with psql before starting the updated application. Run it without a surrounding transaction so PostgreSQL can build the pending index concurrently. Allow time for existing events to be assessed. Run at least one worker. On failure the database rolls back the entire batch, including its progress markers. Check worker logs for `behavior assessment failed`.

Open **Investigate → Behavior**. Each row represents one UTC hour of activity in the last 24 hourly windows. Filter by entity type, exact ID, or assessment. Select a row to see contributions, prior hourly distribution and up to ten retained event links. Open the alert to create a case. A finding is a lead for review and triggers no automatic containment.

## Model v1

* Users are exact nonempty actors on authentication and API activity events (3002 and 6003), scoped by workspace and source. Devices are Defender device IDs scoped by workspace, source and provider tenant. Host names alone do not identify devices. Setup test events are excluded.
* The baseline uses the preceding 28 complete UTC days, excluding the entire assessed day. It needs five observations spread over three days. Short retention can leave profiles in Learning. At most the latest 4,096 observations per entity are considered across history and recent activity. Truncated samples are labeled. Very active entities may have insufficient baseline history.
* Activity at least three times the previous hourly peak and at least five events earns 40 points. An hour absent from history earns 20. A new class and activity combination earns 10. Three or more failures (users) or high-severity findings (devices) earn 30 when they make up at least 60% of activity and exceed the historical share by at least 40 percentage points.
* Scores measure triggered conditions, not probabilities. A score of 60 opens a high-severity alert. Late data updates unalerted windows. The first alert snapshot is frozen so investigators can reproduce the decision from its recorded counts. Devices sharing an anchor event may share an alert. Snapshot lifetime follows its anchor event. The chart shows prior totals by hour of day, not hourly averages.

## API and operations

GET `/api/v1/tenants/{tenant}/behavior` requires events, alerts and cases read scopes together. Use optional `kind=user|device`, `state=learning|watch|alerted`, `entity`, and `after` (the previous page's next UUID). Results are ranked by risk and recency. Use `alert=<uuid>` to retrieve retained snapshots outside the default time range. Tenant policies also apply to evidence and case links.

Monitor outstanding work by counting processed, unchecked eligible events within the model horizon. Older unchecked events outside that horizon do not represent pending work. Test with representative event rates, high-cardinality sources and expected retention before sizing a deployment. Rule thresholds are fixed in this version.

## Entity risk review

Apply [migration 055](../db/055_device_inventory.sql) for managed device context. In Behavior, select an assessment and use Overview for its hourly explanation, Risk factors for the 24-hour calculation, Baseline for the historical distribution and Evidence for event links. The queue ranks hourly assessments. The separate entity score is for investigation only.

GET `/api/v1/tenants/{tenant}/behavior/{id}/risk` requires event, alert and case read access. The server resolves the selected assessment in the workspace and logs the review. It uses the 24 hours ending at the close of that assessment hour. Current case decisions and asset classifications can change the result. Each category contributes its strongest signal once.

| Signal | Points |
| --- | --- |
| Peak hourly behavior | 40% of the peak score, rounded down |
| Independent alert | Low 5, medium 10, high 15, critical 20. Excludes behavior and IOC rules and benign cases. |
| Recorded IOC match | 15% of confidence, rounded down |
| Linked case | Open 5, investigating 8, confirmed 15, benign 0 |
| Asset impact | Low 1, medium 4, high 7, critical 10. Requires asset read access. |

The evidence sample includes up to 4,096 processed events for the source and exact actor or provider-qualified device. Truncation is shown. User asset context comes from explicit event links. Devices use stable inventory identifiers. Restricted reviewers see no asset details and receive zero asset points. Compare scores only with equivalent permissions. These initial weights require validation against analyst-reviewed incidents before operational use.
