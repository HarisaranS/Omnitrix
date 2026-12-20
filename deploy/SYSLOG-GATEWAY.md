# Outbound Syslog gateway

Run one Linux gateway per workspace source on the customer side. In **Setup → Connectors**, register a **Generic webhook** source for the gateway and save its one-time collector token. Use a separate token, listener, and dedicated spool directory for each workspace source. Omnitrix derives tenant and source from that token. Syslog message text and structured data cannot change routing.

Build with `go build -trimpath -o syslog-gateway ./cmd/syslog-gateway` or use `/usr/local/bin/syslog-gateway` from the application image as the container entry point. Run as an unprivileged service account. Create a persistent, private spool directory owned by that account with mode `0700`. Use a local filesystem with durable file and directory sync, and encrypt the volume as appropriate for the telemetry it holds.

| Setting | Purpose |
| --- | --- |
| `OMNITRIX_INGEST_URL` | HTTPS intake URL ending in `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN_FILE` | Protected file containing the workspace collector token |
| `SYSLOG_SPOOL_DIR` | Dedicated persistent spool directory |
| `SYSLOG_LISTEN` | Listener IP and port, default `127.0.0.1:1514` |
| `SYSLOG_SPOOL_BYTES` | Encoded record byte limit, default 256 MiB |
| `SYSLOG_SPOOL_RECORDS` | Record count limit, default 100,000 |
| `SYSLOG_TLS_CERT_FILE`, `SYSLOG_TLS_KEY_FILE`, `SYSLOG_CLIENT_CA_FILE` | Server certificate, private key, and dedicated trusted client CA. All three are required for non-loopback listeners. |

Configure the sending relay for RFC 5424 messages with octet-counted framing and mutual TLS for network connections. Plain TCP is limited to the local host for a co-located relay. Maximum frame size is 16 KiB. The initial normalization maps common OpenSSH failed authentication messages to the existing failed sign-in detection. Other supported messages remain searchable as generic Syslog, with the original frame in raw evidence. [Syslog message format](https://www.rfc-editor.org/rfc/rfc5424.html) · [Octet-counted framing](https://www.rfc-editor.org/rfc/rfc6587.html)

The gateway persists records before forwarding and retries with their original IDs after outages or restarts. It releases files only after Omnitrix acknowledges each record as accepted or duplicate. A full queue pauses reads so TCP backpressure can propagate. Configure a durable sender queue for disconnections and hosts that may restart. Syslog over TCP or TLS does not provide a per-message durable gateway receipt, so the no-loss guarantee begins once a record is durably spooled. Repeating an identical Syslog message at the sender creates a distinct observation. Monitor any repeated forwarding errors in the service logs and check **Operations** for source freshness in Omnitrix.

Drain the spool before changing its token or URL. To bring up a replacement while the old queue drains, provision a separate source, token, listener, and spool. A nonempty spool refuses to open with a different credential or destination.
