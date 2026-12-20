# Slack escalation and Jira case tickets

Apply [013_case_integrations.sql](../db/013_case_integrations.sql) before upgrading the API and workers. Run at least one instance in `all` or `worker` mode. Deploy the same integration configuration across replicas and mount the credential files on delivery workers only.

Add `case_integrations` to the deployment configuration. Set one destination per integration per tenant and use a verified HTTPS Omnitrix origin for case links.

```json
{
  "case_integrations": {
    "case_origin": "https://soc.example.com",
    "tenants": [{
      "tenant": "example",
      "slack_webhook_file": "/run/secrets/example-slack-webhook",
      "jira": {
        "site": "https://example.atlassian.net",
        "cloud_id": "2a4485a8-02bf-44d7-b4ef-af330e9911c5",
        "project_key": "SOC",
        "issue_type_id": "10001",
        "token_file": "/run/secrets/example-jira-token"
      }
    }]
  }
}
```

- **Slack** posts a link and minimal case metadata when the SLA worker escalates an overdue case. Configure an Incoming Webhook for the intended channel and store its URL in the protected file. [Slack Incoming Webhooks and rate limits](https://docs.slack.dev/apis/web-api/rate-limits/)
- **Jira Cloud** uses a scoped service-account API token. Grant read and write Jira work scopes and project permissions to browse and create issues. The issue type must accept summary, description, and labels. Set `jira_ticket_creation: true` on each direct analyst membership authorized to send cases to Jira. The analyst requests creation from **Slack and Jira** in the case. The issue contains the case identifier, severity, and a link. [Atlassian service-account API tokens](https://support.atlassian.com/user-management/docs/manage-api-tokens-for-service-accounts/) · [Jira create issue API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post)

The worker sends requests to Slack's webhook host and the Atlassian API gateway over HTTPS. Delivery does not include case titles, handoff notes, raw events, or evidence contents. Case links still require Omnitrix sign-in and tenant access. The API and audit trail expose delivery status and bounded error categories.

## Retry and recovery

A queued delivery is committed in PostgreSQL before any provider call. Replicas claim work with a lease. Transient failures use bounded exponential backoff and honor a provider's `Retry-After` header. Slack Incoming Webhooks can deliver duplicates if the response is lost. Jira creation is queued once per case. If Jira might have accepted a create request, Omnitrix searches for the issue by its unique label instead of repeating the create. If that search cannot confirm delivery, inspect the intended Jira project for `omnitrix-<delivery reference>` before creating an issue manually. [Jira issue search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/)

Keep each tenant's credential file tied to the intended channel or Jira account. When rotating a Slack webhook, use the same channel or drain existing deliveries before moving it. A queued Jira delivery is pinned to its configured site, Cloud ID, project and issue type. Credential rotation can preserve those identifiers. Every queued request and completed attempt is recorded in the audit log.

## Bidirectional Jira sync

Apply [018_jira_sync.sql](../db/018_jira_sync.sql). Under a tenant's existing `jira` configuration, opt in with a service-account ID and four distinct Jira status IDs.

```json
"sync": {
  "account_id": "your-jira-service-account-id",
  "status_ids": {
    "open": "10000",
    "investigating": "10001",
    "confirmed": "10002",
    "benign": "10003"
  }
}
```

Use status IDs from the project's workflow. Give the dedicated account permission to browse the linked issues, transition their statuses, and add comments. Include `read:jira-user` for the current-account check alongside the Jira work scopes. The worker verifies the account and the linked issue's project. It polls linked issues and establishes a baseline on the first successful status check. Later changes in either system synchronize to the other. If both sides changed since the baseline, the Omnitrix disposition wins. An active disposition hold defers incoming status changes. Jira transitions that need additional fields must be resolved in the Jira workflow. [Jira issue transitions](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-transitions-get) · [Jira current-account endpoint](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-myself/#api-rest-api-3-myself-get)

Use **Comment to share with Jira** in the case integration panel to send a comment. Ordinary case and activity notes stay in Omnitrix. Incoming unrestricted Jira comments appear in the case activity timeline for direct analysts. The worker skips comments marked restricted or internal by Jira and imports plain text. Comments synchronize as new entries. Edits and deletions do not propagate. [Jira issue comments](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-comments/)

The worker uses tenant-scoped leases, retained remote comment IDs, bounded retries, and provider retry delays. Comments created by the integration account are excluded from inbound import. When a create response is ambiguous, Omnitrix checks recent comments for the original delivery reference before declaring the result unresolved. Omnitrix does not automatically repost an ambiguous comment. The activity timeline records comment delivery outcomes and status synchronization. A failing poll remains eligible for future checks, so fixing credentials or permissions can restore sync.

Before resuming integrations after a restore-based rollback, reconcile already-delivered Jira status changes and comments against the restored queue. Keep sync disabled during rehearsal or recovery until the linked projects and pending work have been reviewed.
