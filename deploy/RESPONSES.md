# Approval-gated response playbooks

Omnitrix supports two tenant-local defensive actions on a case.

| Playbook | Effective action | Rollback |
| --- | --- | --- |
| Hold disposition | Blocks writes to the case disposition and notes. | Removes the hold and permits edits at the current case revision. |
| Priority review | Marks the case for priority review in case details and the queue. | Removes the priority marker. |

Both actions are temporary case controls. They run in PostgreSQL and require no endpoint agent, remote command runner, or external service credential.

## Upgrade and permissions

For an existing Stage 4 database, apply the migration as its administrator. Apply the [SOC Copilot migration](COPILOT.md) before starting the current release.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/004_response_playbooks.sql
```

Assign response permissions to direct tenant analysts in their existing membership entries. Use distinct identity-provider subjects for the requester and reviewer.

```json
{
  "memberships": [
    {
      "tenant": "example",
      "subject": "requesting-analyst-subject",
      "role": "analyst",
      "response_scopes": ["response:request"]
    },
    {
      "tenant": "example",
      "subject": "reviewing-analyst-subject",
      "role": "analyst",
      "response_scopes": ["response:review"]
    }
  ]
}
```

`response:request` permits previews and requests. `response:review` permits approval, rejection and manual rollback. A subject with both permissions still needs another reviewer for their own request. Response permissions are assigned to direct memberships. Case readers can inspect response history.

## Workflow

1. Open **Response playbooks** on a case, select an action and duration, and run **Dry run**. The preview records an audit entry and binds the exact version, case revision and duration. The preview expires after 15 minutes.
2. Enter a reason and select **Request approval**. The request expires after 15 minutes if no reviewer decides. If the case revision changes, create a new preview.
3. A different reviewer opens the case and selects **Approve and execute** or **Reject**. Approval and activation share a database transaction with the audit entries.
4. A reviewer can select **Rollback**. The effect also ends automatically after its approved duration. Each action accepts a duration from 1 to 60 minutes. The expiry worker records automatic rollback and proposal expiry in the audit log.

Requests use the server-issued preview ID. Retrying the same request or decision preserves the existing run and avoids duplicate execution. An active or pending run occupies one slot per case and playbook until the decision or expiry worker closes it. Activation and case writes take the same case lock. The effective case flags check the database deadline, so the action ends even if the expiry worker is temporarily delayed. Rollback removes the effect without overwriting case changes.

Preview, request, review, execution, expiry and rollback events use the existing append-only audit stream and external archive path. PostgreSQL backups include response state. Before bringing a recovered instance online, use the original deployment's identity configuration and verify the current case controls and external audit receipts.
