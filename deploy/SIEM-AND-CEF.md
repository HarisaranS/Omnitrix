# SIEM and security product ingestion

This release adds two read-only pull connectors and eight CEF forwarding profiles. Use a separate Omnitrix collector token and persistent state directory or spool per workspace source. The authenticated collector determines the destination workspace. Provider credentials and searches stay on the collector host.

## Splunk and Wazuh pulls

Build `go build -trimpath -o siem-connector ./cmd/siem-connector` or use the bundled binary. Schedule it every minute on a trusted worker with access to the provider and Omnitrix. Use certificates trusted by the worker and a provider credential limited to the relevant customer data.

| Environment | Configuration |
| --- | --- |
| `SIEM_PROVIDER` | `splunk` or `wazuh` |
| `SIEM_PROVIDER_ORIGIN` | HTTPS search or indexer origin, including the port if needed |
| `SIEM_PROVIDER_SECRET_FILE` | Protected file containing the Splunk API bearer token or Wazuh indexer password |
| `SIEM_SAVED_SEARCH` | Splunk saved search name, with access restricted to the intended indexes |
| `SIEM_USERNAME` | Wazuh indexer read-only account |
| `SIEM_STATE_DIR` | Persistent writable state directory unique to this source |
| `OMNITRIX_INGEST_URL`, `OMNITRIX_COLLECTOR_TOKEN_FILE` | HTTPS intake URL and workspace-bound credential |

Splunk executes a named saved search through the v2 export endpoint. Configure the search to respect dispatcher time bounds and emit `event_id` (stable unique source ID), `event_time` (RFC 3339), and optional `actor`, `message`, and `action`. Emit `action=authentication-failure` only for confirmed authentication failures. Wazuh reads findings from `wazuh-findings-v5-*` using `@timestamp`, the index document ID, and the Wazuh finding's `event.action`. Give the Wazuh account read access only to the intended tenant findings. [Splunk export reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.4/search-endpoints/search-endpoint-descriptions) · [Wazuh findings search](https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html)

Each poll processes a bounded time window, and advances the durable checkpoint only after acknowledgement. The first run catches up from roughly an hour before the cutoff, up to five minutes per invocation with a two-minute overlap. The job fails closed on partial or oversized responses. Keep each window at or below 1,000 records by selecting relevant Splunk data or qualifying the Wazuh tenant workload. Confirm source health and query coverage in Operations.

## CEF forwarding profiles

Configure each source to export CEF directly where supported, or use a trusted relay to convert its export into CEF. Have the relay put the specified profile in the RFC 5424 APP-NAME and send octet-counted frames through the existing [Syslog gateway](SYSLOG-GATEWAY.md). Select the vendor spelling below when converting. Vendor formats, permissions, and available export methods vary by product and version. [CEF header format](https://learn.microsoft.com/en-us/azure/sentinel/cef-syslog-ama-troubleshooting) · [Provider forwarding reference](https://learn.microsoft.com/en-us/azure/sentinel/unified-connector-cef-device)

| Product | Relay APP-NAME | CEF Device Vendor |
| --- | --- | --- |
| Cortex XDR | `cortex-xdr` | Palo Alto Networks |
| SentinelOne | `sentinelone` | SentinelOne |
| CrowdStrike Falcon | `crowdstrike` | CrowdStrike |
| Palo Alto Networks PAN-OS | `pan-os` | Palo Alto Networks |
| Check Point | `checkpoint` | Check Point |
| Trend Micro Deep Security | `trendmicro-deep-security` | Trend Micro |
| Trend Micro Apex One | `trendmicro-apex-one` | Trend Micro |
| Zscaler | `zscaler` | Zscaler |

The gateway validates the CEF header, retains the product, event class, name and reported severity, and preserves the original frame as raw evidence. CEF extensions stay in raw evidence. The delivery guarantee begins once a frame has been durably spooled. Repeated frames from the sender are independent observations.

## OCSF mapping and detection

Omnitrix uses its existing OCSF 1.3-based intake profile. A confirmed Splunk or Wazuh authentication failure maps to Authentication class 3002, sign-in activity 1, and failure status 2, so it reaches the existing failed-sign-in rule. Unclassified SIEM records and heterogeneous CEF headers use Omnitrix extension classes and retain source metadata. CEF severity is preserved for analysts, and does not automatically create an Omnitrix alert. Use source-scoped detections after the vendor semantics have been verified. The intake profile is a supported subset and extension of OCSF 1.3 rather than a schema-conformance claim.
