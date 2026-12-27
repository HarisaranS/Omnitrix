# Interrupted 24-hour test · 23 December 2026

The workload began at 14:23:52 UTC. The user service journal recorded a stop at 15:21:14 UTC and PostgreSQL completed shutdown. The initiator is unknown. The last checkpoint at 15:20:50 showed 171,000 accepted events at approximately 50/s, 8,600 replays, zero schedule delay and no reported workload error. Only 57 minutes of the intended day were observed.

The last interval’s p95 was 12.6 ms for alerts, 9.5 ms for case details, 27.9 ms for search and 251.9 ms for case workflows. The runner logged 341 workflows. Across 58 samples, host CPU peaked at 71.08%, runner RSS at 45,224 KiB, available memory bottomed at 4,526,180 KiB and free disk at 37,124,943,872 bytes. Detection and behavior queues each peaked at 100 and ended at zero. Other builds shared the host. There is no evidence of a sustained backlog causing shutdown.

The earlier 51,000-event checkpoint matched 5,100 expected alerts with no missing events or duplicate alerts. Final reconciliation never ran. The full event mappings, replay outcomes and case revisions remain unverified. The erroneous PASS was corrected to INTERRUPTED and the runner now requires successful test and reconciliation markers. A fresh uninterrupted run is required. Do not combine runs.

On 26 December the service remained inactive. The demo app and database reported healthy and the gateway rejected anonymous access with HTTP 401.
