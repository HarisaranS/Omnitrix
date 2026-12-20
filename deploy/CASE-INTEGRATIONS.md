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
