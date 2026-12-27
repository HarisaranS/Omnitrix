# MISP threat intelligence

Apply [migration 027](../db/027_misp_sync.sql) before starting the API. In **Setup → Connectors**, register **MISP threat intelligence** with a source name, secret reference, and freshness threshold. Save the one-time collector token. This credential is bound to the workspace and feed.

On MISP, give the job a read-only API key with visibility into the data you intend to consume. Use a curated tag that selects the published IDS indicators approved for your SOC. The job calls the native paginated `POST /attributes/restSearch` endpoint over HTTPS. It requests published, nondeleted IDS attributes and applies MISP warninglists. Imports support exact domains and hostnames, IPv4 and IPv6 addresses, and SHA-256 hashes. Compound values and network ranges are outside this feed format. [MISP Automation API](https://www.misp-project.org/openapi/)

Install `misp-connector` from the Omnitrix image or build it with `go build -o misp-connector ./cmd/misp-connector`. Install [the scheduled job service template](omnitrix-job@.service) and [the MISP timer](omnitrix-misp.timer). Create the dedicated `omnitrix-misp-connector` service user and use a root-managed `/etc/omnitrix/misp-connector.env`:

```dotenv
MISP_URL=https://misp.example.org
MISP_TAG=omnitrix-approved
MISP_API_KEY_FILE=/run/omnitrix/misp-api-key
OMNITRIX_MISP_URL=https://soc.example.org/api/v1/ingest/misp/snapshot
OMNITRIX_COLLECTOR_TOKEN_FILE=/run/omnitrix/misp-collector-token
MISP_STATE_DIR=/var/lib/omnitrix-misp-connector
```

Mount both secret files so only the job can read them. Install any private CA into the runner's trust store. Run `systemctl start omnitrix-job@misp-connector.service` for the first sync, then `systemctl enable --now omnitrix-misp.timer` for a 15-minute interval with jitter. Run one job per registered feed and use a separate state directory per job. The job retries transient failures and keeps longer provider retry deadlines across timer invocations.

In **Threat intel → Feed health**, check the last attempt, last successful sync, freshness, and indicator count. Expand **Health history** for failures and retries. Select the feed to filter the indicator catalog. The command commits indicators only after all pages have been read. A sync is bounded to 64 pages and 5,000 distinct supported indicators. Split larger curated sets into separate tagged sources. The catalog uses `misp/<source>` as feed provenance and refreshes imported indicators for seven days with the default confidence of 50. Indicators absent from subsequent pulls age out at expiry. Revoking the collector withdraws its current indicators immediately. Alerts preserve matched evidence after expiry or revocation.

Apply [migration 060](../db/060_indicator_investigation.sql) outside an enclosing transaction to index indicator investigations. In **Indicators**, open a card and select **Matched activity** to see up to 20 retained matches for that exact indicator and feed. Opening event, alert, and case records requires the corresponding workspace permissions.
