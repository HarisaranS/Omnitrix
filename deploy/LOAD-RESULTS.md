# Local mixed-workload qualification · 23 December 2026

[Reproduction and migration instructions](GROWTH.md#concurrent-analyst-and-recovery-qualification)

## Scope

The local application router served synthetic HTTP traffic backed by PostgreSQL 16.16 with 128 MB shared buffers, fsync on, synchronous commit on, a private Unix socket and the restricted application role. The host exposed 16 logical CPUs and approximately 15.3 GiB of RAM, shared with desktop applications. The database pool allowed 16 connections. This workload exercises one workspace and one source, two initial detection workers, the behavior worker, 20 reader identities, one case writer and one paced collector.

The fixture uses 100 records per request, approximately 1 KB per record, 2,000 recurring actors, a fixed 10% failed sign-in rate and the repository rules with failed sign-ins elevated to high in memory. A single seed event, alert and case are excluded from delivery totals. The replay test resubmits the same payload every twentieth batch. Worker cancellation and restart leave PostgreSQL running. The load generator checks persisted status and revision after each case disposition.

## Bottlenecks and changes

The original Stage 4 test passed with 210,000 events and 21,000 detections. It omitted actor histories and repeated case writes. The first expanded probe hit HTTP 503 with 19,908 pending events after accepting 24,500 workload records. Backpressure remained enabled. An actor lookup filtered out 24,498 rows to return three matches under the application role.

Migration 053 maintains actor, timestamp and sign-in outcome projections in PostgreSQL. This lets security-scoped queries use simple indexed comparisons. Behavior processing takes the oldest eligible work first, groups pending observations for the same actor, batches non-alerting writes and immediately continues when busy. The newest-first alert list carries the selected fields through pagination and avoids joining the page back to a full table scan. Paginated keyword search resolves IDs from the ordered keyword index before looking up individual records.

On the same 21,001-alert database, the original generic alert query scanned 21,001 alert rows. The revised plan fetched 51 using the queue index. After one warmup per query, median execution across ten runs fell from 4.853 ms to 0.692 ms. This comparison measures database execution only.

## Limits

This test does not establish a maximum sustained rate. The three-minute profile does not cover a long soak, the separate ten-minute pilot profile, accumulated production history, competing tenants, a cold replica promotion, external network latency or live provider delivery. Detection latency measures the database timestamps from intake to alert creation. It excludes transaction commit and browser refresh. The case workflow includes multiple HTTP calls. Repeat measurements with representative production distributions and infrastructure before sizing a deployment.

## Repeatability

The first complete optimized mixed run accepted 30,000 steady events in 59.94 seconds and 180,000 burst events in 120.55 seconds. Detection p95 was 213 ms and 223 ms respectively. The run recorded 10,500 duplicate receipts and completed 92 case workflows. Initial detection and behavior processing drained within 2.89 seconds after ingestion.

A [fresh default-settings repeat](benchmarks/2026-12-23-default.log.txt) completed all 210,000 unique events and 21,000 unique alerts with zero missing or incorrect associations. The burst took 158.88 seconds and failed the throughput gate. The PostgreSQL log reported WAL-driven checkpoints as little as 28 seconds apart. All 111 closed cases had the expected revision. The script independently checked the expected ID range and event-to-alert mapping after the run.

A probe with 512 MB shared buffers, 4 GB max WAL size and pglz WAL compression ran concurrently with the Go regression suite in a different cluster on the same computer. It stopped on a five-second statement timeout in the event term insert after accepting 15,800 events. Those 15,800 distinct events and 1,580 distinct alert anchors were retained. The probe is a failed run, excluded from successful throughput results. Neither database durability nor the timeout was relaxed for subsequent measurements.

The [isolated tuned repeat](benchmarks/2026-12-23-tuned.log.txt) retained all 210,000 events with the correct 21,000 alerts and 94 confirmed cases. At 122.61 seconds for the burst it still missed the 121-second acceptance ceiling. The previous expression indexes remained on disk alongside the new lookup indexes and incurred work on event inserts and updates. Migration 054 replaces four of them with one cross-source index and the source-specific indexes already built by migration 053. The lookup fields also serve investigation timeline and managed sequence queries.

## Final mixed run

[Full benchmark output and independent SQL counts](benchmarks/2026-12-23-consolidated.log.txt)

With both migrations and the optional performance profile, the final run passed the configured duration and latency gates. It accepted 30,000 steady records in 59.888 seconds and 180,000 burst records in 120.241 seconds (about 1,497 unique events/s over the burst). The generator allowed one second of schedule slippage per phase. This run had no competing regression suite. The database used 512 MB shared buffers, 4 GB max WAL size, pglz WAL compression, fsync and synchronous commit.

| Measurement | Observations | p95 |
| --- | ---: | ---: |
| Steady detection | 3,000 | 212 ms |
| Burst detection | 18,000 | 214 ms |
| Alert queue | 1,233 | 15.00 ms |
| Indexed keyword search | 1,233 | 33.94 ms |
| Case detail | 1,234 | 11.24 ms |
| Case opening, investigation, confirmation and reload | 92 | 69.55 ms |
| Collector batches including serialization and retries | 2,100 | 68.99 ms |

The database held 210,000 distinct workload IDs and 21,000 alerts anchored to 21,000 distinct events. Each expected ID and failed-sign-in match was reconciled. There were zero missing or wrong mappings, zero incorrect rule or severity values and zero incorrect case revisions. All 10,500 replayed records received duplicate acknowledgments. Both processing queues reached zero within 4.11 seconds after intake ended. The results apply to this finite synthetic profile. Variation across runs precludes treating them as a sustained production guarantee.

## 24-hour run context · 23 December 2026

The soak started at 14:23:52 UTC on a shared development host. From approximately 14:33 UTC, separate browser and Go fixtures and local container builds shared its CPU, memory and disk. They used separate databases. At 14:36:50 UTC the latest interval's search p95 reached 150.6 ms with 39,000 events acknowledged and zero schedule delay. At 14:38:50 UTC it was 35.4 ms with 45,000 acknowledged. Include those samples when assessing the run. Check the final reconciliation separately before making integrity claims. The running binary predates the asset discovery changes.

A second build overlapped the 14:39:50 UTC sample (212.2 ms search p95). The 14:41:50 UTC sample measured 40.3 ms with 54,000 acknowledgements and zero schedule delay. A read-only reconciliation of the first 51,000 expected event IDs found 51,000 distinct records, 5,100 matching alerts, zero duplicate anchors and zero keyword-index discrepancies. This is an interim checkpoint.

## Five-source qualification · 26 December 2026

[Reproduce the multi profile](GROWTH.md#five-concurrent-collectors). This loopback run used synthetic normalized authentication events through five independent HTTP credentials in one workspace. The test covered downstream ingestion and analyst workflows. Vendor polling, vendor outages and external network latency were outside scope.

Early probes exposed a workspace-wide lock timeout and a cold-plan timeout during keyword foreign-key verification. Concurrent inserts now share an intake gate and serialize final accounting. Endpoint writes remain ordered per feed. The trigger in migration 059 favors indexed foreign-key checks. Behavioral profile reads are batched. Intake retries once after a definitive lock or deadlock abort.

| Test | Burst duration | Search p95 | Case workflow p95 | Outcome |
|---|---:|---:|---:|---|
| [Application fixes](benchmarks/2026-12-26-multi-before-tuning.log.txt) | 119.72 s | 371.6 ms | 824.3 ms | Case latency missed |
| [Smoother background writes](benchmarks/2026-12-26-multi-writer.log.txt) | 126.54 s | 353.0 ms | 602.5 ms | Burst and case latency missed |
| [Larger cache and shorter vacuum interval](benchmarks/2026-12-26-multi.log.txt) | 119.77 s | 42.1 ms | 100.4 ms | Passed |

All three completed runs reconciled. The final run used PostgreSQL 16.16 with fsync, full-page writes and synchronous commits enabled. Each source delivered 42,000 unique records and generated 4,200 alerts. A further 10,500 replayed records returned duplicate receipts. All 91 case workflows persisted the intended alert link and disposition. Independent SQL found no missing processing, extra alert anchors, projection errors or wrong case revisions. One seed record is included in metering only. The two worker queues drained in 2.25 seconds after the burst.

The optional local performance profile uses 1 GB shared buffers, a 10-second autovacuum interval, 16 MB WAL buffers and the background writer settings in compose.performance.yaml. Test these settings on deployment hardware before adoption. These are individual short runs on a shared desktop. Storage contention varied between runs. The measurements do not establish sustained production capacity.
