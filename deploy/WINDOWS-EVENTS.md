# Windows Event Log connector

The connector reads event **4625** from the local Windows **Security** channel through the Windows Event Log API. It maps the event to Omnitrix authentication failure, retains the original Windows XML as raw evidence, and forwards to the workspace bound to its collector token. No inbound listener or Omnitrix database access is required. [Microsoft event 4625 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)

1. In Omnitrix **Setup → Connectors**, register a **Generic webhook** source and save its token to a protected file on the Windows host. Use one connector spool per host and workspace source.
2. Create a local NTFS directory for the spool and restrict its ACL to the task account and authorized administrators. Use a stable host ID unique within that source. The task account needs permission to read the local Security channel. Confirm that the host's audit policy emits failed sign-in events.
3. Build with `go build -trimpath -o windows-event-connector.exe ./cmd/windows-event-connector` on 64-bit Windows, or cross-build with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` on Linux. Run the executable under a supervised Windows startup task using the protected configuration below. Confirm the collector source becomes active in **Operations** and look for **Windows failed sign-in (4625)** in Events and **Failed sign-in** in Alerts.

| Setting | Value |
| --- | --- |
| `WINDOWS_EVENT_HOST_ID` | Stable operator-assigned host identifier, for example `workstation-104` |
| `WINDOWS_EVENT_SPOOL_DIR` | Existing private local NTFS directory |
| `WINDOWS_EVENT_SPOOL_BATCHES` | Maximum outstanding batches, 1–4096, default 128, with up to 8 events per batch |
| `OMNITRIX_INGEST_URL` | HTTPS Omnitrix intake URL ending in `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN_FILE` | Protected file containing this source's workspace collector token |

On the first run the connector reads retained matching events from oldest to newest. It records the bookmark together with the durable batch and removes that batch only after intake has acknowledged every record. A restart uses the newest buffered bookmark or the last acknowledged bookmark and retries with stable event IDs. Drain pending batches before rotating the source token. Use a fresh spool for a different host or workspace source.

A full spool pauses reads until space becomes available. Size the Windows Security log for events that accumulate beyond the spool during an outage. Events discarded by Windows before collection are outside the delivery guarantee. If the saved bookmark disappears after log rollover or a log clear, collection stops at that bookmark and reports the failure while existing batches remain eligible for forwarding. Investigate the gap and preserve pending batches before provisioning a fresh spool to read the surviving log. [Windows Event Log bookmarks](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events)
