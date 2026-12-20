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

Configure the sending relay for RFC 5424 messages with octet-counted framing and mutual TLS for network connections. Plain TCP is limited to the local host for a co-located relay. Maximum frame size is 16 KiB. Common OpenSSH failed authentication messages map to the failed sign-in detection. Supported FortiGate traffic is normalized separately. Other messages remain searchable as generic Syslog, with the original frame in raw evidence. [Syslog message format](https://www.rfc-editor.org/rfc/rfc5424.html) · [Octet-counted framing](https://www.rfc-editor.org/rfc/rfc6587.html)

The gateway persists records before forwarding and retries with their original IDs after outages or restarts. It releases files only after Omnitrix acknowledges each record as accepted or duplicate. A full queue pauses reads so TCP backpressure can propagate. Configure a durable sender queue for disconnections and hosts that may restart. Syslog over TCP or TLS does not provide a per-message durable gateway receipt, so the no-loss guarantee begins once a record is durably spooled. Repeating an identical Syslog message at the sender creates a distinct observation. Monitor any repeated forwarding errors in the service logs and check **Operations** for source freshness in Omnitrix.

Drain the spool before changing its token or URL. To bring up a replacement while the old queue drains, provision a separate source, token, listener, and spool. A nonempty spool refuses to open with a different credential or destination.


## FortiGate firewall traffic

Configure the FortiGate or an authenticated relay to send the default FortiOS key-value traffic payload. Have the relay wrap that payload in RFC 5424 with `APP-NAME=fortigate` and forward it to the gateway with octet-counted framing. Preserve the original timestamp and payload when the relay builds the envelope. Use a separate workspace-scoped collector credential and spool for each customer source. [FortiOS sample traffic logs](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/986892/sample-logs-by-log-type)

The gateway recognizes `type=traffic` with `subtype=forward` or `subtype=local`. Supported records use Network Activity class `4001` and retain the vendor action, source and destination IPs, IP protocol, and available ports and policy ID. The **Firewall traffic denied** rule creates a low-severity alert for each explicit `action=deny`. The normalized record and raw Syslog remain available from the alert. Other actions produce telemetry without triggering this rule. Malformed or unsupported vendor payloads remain generic Syslog records for inspection. [FortiOS traffic action definitions](https://docs.fortinet.com/document/fortigate/7.0.6/fortios-log-message-reference/13/13-log-id-traffic-end-forward) · [OCSF Network Activity](https://github.com/ocsf/ocsf-schema/blob/v1.3.0/events/network/network_activity.json)

A deny is evidence that the firewall applied policy. Use relay filtering to choose which denied traffic to send if the default per-event alert is too noisy for the workspace.

## BIND 9 DNS policy logs

Forward the BIND 9 Response Policy Zone log message body in an RFC 5424 envelope with `APP-NAME=named`. If the source is a BIND log file, the relay should move timestamp and logging metadata into the envelope so the message body starts with `client`. Use the same octet-counted framing and workspace-specific spool as other Syslog sources. [BIND 9 Response Policy Zone logging example](https://bind9.readthedocs.io/en/v9.18.39/chapter6.html)

The gateway recognizes explicit QNAME policy rewrites with actions `NXDOMAIN`, `NODATA`, and `DROP`. It records the queried name, matched name, query type, client address and port, policy action and rule, alongside the raw frame. The **DNS query blocked** rule creates a low-severity alert for these records. Ordinary NXDOMAIN replies, policy passthrough, unsupported policy triggers, and malformed records remain available as generic Syslog and do not match the rule. [OCSF DNS Activity](https://schema.ocsf.io/1.3.0/classes/dns_activity)

## FortiMail email gateway logs

Forward raw FortiMail History/Statistics key-value messages in an RFC 5424 envelope with `APP-NAME=fortimail`. Use the same authenticated relay, octet-counted framing, and workspace-specific spool as other Syslog sources. [FortiMail History/Statistics format](https://docs.fortinet.com/document/fortimail/7.0.0/log-reference/449609/history-statistics-logs)

The **Phishing email blocked** rule matches `type=statistics` with the FortiGuard Phishing classifier (`0x33`), an explicit SMTP Reject disposition (`0x04`), and a valid session identifier. The normalized evidence includes the session ID, verdict, and disposition. The original frame remains available under raw evidence and may contain sensitive email metadata. Other classifiers, delivered messages, compound dispositions, and malformed records remain generic Syslog. [FortiMail classifiers and dispositions](https://docs.fortinet.com/document/fortimail/7.4.0/log-reference/47449/log-message-dispositions-and-classifiers)
