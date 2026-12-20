# AWS CloudTrail management-event connector

The connector polls CloudTrail Event history in a single AWS account and Region. Run one scheduled instance per account and Region, with a distinct Omnitrix source name, collector credential, and persistent checkpoint for each instance. Failed AWS console sign-ins feed the existing failed-sign-in detection. Other management events are searchable as API activity. Evidence stores event ID, service, action, timestamp, Region, account, identity identifiers, error code, and console outcome. The projection excludes request parameters and other response data.

CloudTrail LookupEvents provides up to 90 days of regional management-event history and allows two lookup requests per second per account and Region. Use the relevant sign-in Regions for your accounts. This connector suits bounded polling workloads. Higher-volume trails and data events require a streamed delivery connector. [AWS CloudTrail LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)

## Deploy

1. Apply [008_collector_health.sql](../db/008_collector_health.sql) before rolling out the new API.
2. Install AWS CLI v2 on the job host and build the connector with `go build -trimpath -o /usr/local/bin/cloudtrail-connector ./cmd/cloudtrail-connector`. Use a workload role scoped to the account, with `cloudtrail:LookupEvents`. The connector checks the role's account with STS GetCallerIdentity before looking up events.
3. Add a collector entry for the tenant in the Omnitrix configuration. Use a distinct source such as `aws-cloudtrail-us-east-1` and the SHA-256 digest of a fresh random collector token. Deploy the configuration consistently across API nodes.
4. Install [omnitrix-job@.service](omnitrix-job@.service) and [omnitrix-job@.timer](omnitrix-job@.timer). Create the `omnitrix-cloudtrail-connector` system user and a protected `/etc/omnitrix/cloudtrail-connector.env`. Enable `omnitrix-job@cloudtrail-connector.timer`. On container deployments, schedule the binary on a job image with AWS CLI v2 and mount its checkpoint on persistent storage.

| Variable | Value |
| --- | --- |
| `AWS_REGION` | Region to poll |
| `CLOUDTRAIL_ACCOUNT_ID` | Expected 12-digit AWS account ID |
| `CLOUDTRAIL_CHECKPOINT_FILE` | Dedicated path such as `/var/lib/omnitrix-cloudtrail-connector/checkpoint` |
| `OMNITRIX_INGEST_URL` | HTTPS origin followed by `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN` | Token corresponding to this tenant and source |

## Operate

Normal polls end five minutes behind the current time and include a 15-minute overlap for delayed visibility. The first poll covers 30 minutes. After an outage, each successful run advances the checkpoint by at most 15 minutes. A window is committed only after all pages receive complete accepted or duplicate acknowledgements. A failure keeps the previous checkpoint. Transient failures retry up to three times with backoff, and the next scheduled run can resume the window. Persistent throughput above the polling capacity requires a different delivery model.

The **Operations** tab shows the latest reported poll state, attempt, error category, and last successful poll alongside ingestion freshness. If the API cannot receive a status update, the last report remains visible with its timestamp and the job logs the delivery failure. Use the scheduled job's exit status and report timestamp to detect a stopped connector or an unreachable API. The console shows bounded error categories and excludes AWS error text and credentials.
