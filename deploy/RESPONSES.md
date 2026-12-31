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

Apply pending migrations in order, including [migration 061](../db/061_automation_state_history.sql) for state-filtered Automation history, [migration 062](../db/062_response_queue.sql) for the durable execution queue, and [migration 063](../db/063_branch_actions.sql) for ordered branch actions. Run migration 061 outside a transaction because it builds the index concurrently.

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

`response:request` permits previews and requests. `response:review` permits approval, rejection and manual rollback. A subject with both permissions still needs another reviewer for their own request. Before execution, the server checks that the requester retains response access in the workspace. Case readers can inspect response history on the case.

## Workflow

In **Automation**, use **Playbooks** to author a conditional workflow, **Triggers** to configure requests for new cases, and **Manual run** to preview a response on a selected case. **Approvals** shows open requests. **Execution history** supports status filtering and links to the case and step outcomes.

Choose **If / Else** to configure one condition and one or two defensive actions per path. Each path can use each built-in action once. Drag actions within a path or use the inspector to change their order. The condition can use case status, alert severity, or both. When both fields are set, both must match. The dry run or case-opened trigger snapshots the selected path against the case revision. After independent approval, the worker applies that path in saved order, rolls back any earlier effects if a step conflicts, and records the other path as skipped.

After applying [migration 064](../db/064_playbook_merge.sql), use **Add merge** to attach an ordered shared follow-up sequence. Each follow-up must use an action that neither branch already uses. **Handoff review** adds a temporary flag to the case detail. Shared actions run once after the selected branch succeeds, within the same rollback transaction.

[Migration 065](../db/065_playbook_switch.sql) adds **Switch** workflows with two or three ordered conditions and a required Default path. The first matching condition selects its path, and Default is used when none match. Each path can rejoin at Merge. Existing sequences and If / Else definitions use the same approval and rollback workflow.

[Migration 066](../db/066_playbook_wait.sql) adds one optional **Wait** node to workflows. Its delay starts after independent approval and lasts 1 to 3600 seconds before the first action. PostgreSQL stores the resume time. After a restart the worker still enforces the original schedule and rechecks the case revision and permissions before execution. Reviewers can cancel a waiting run, or use rollback after execution.

[Migration 067](../db/067_inline_playbook_wait.sql) adds up to six inline waits. Select an action to insert a wait after it, or select Merge to insert a wait before the shared follow-ups. Waits can move within their own lane. At each pause, Omnitrix commits completed step results with the resume time. A restarted worker skips completed steps. Action durations still run from the time each action was applied. Reviewers can roll back a paused run, and a later conflict also undoes any earlier effects that are still active.

[Migration 068](../db/068_playbook_error_path.sql) adds up to three retries per defensive action when another run already holds that action on the case. Set an initial delay from 1 to 300 seconds. Subsequent delays double. Attempt counts and due times survive a restart, and successful steps are skipped on retry. On a terminal action conflict the worker rolls back earlier effects, then runs the optional Error path. Approval covers the error path too. A changed case or lost permission stops the run and rolls back earlier effects.

[Migration 069](../db/069_sub_workflows.sql) adds **Sub-workflow** nodes. Select a step or lane in the builder and choose **Add sub-workflow**. Select a saved playbook from the same workspace. The parent saves the resolved playbook chain. Its dry run and execution history identify where each action and wait came from. One independent approval covers all levels, and rollback removes active effects across the chain. Calls can nest up to four levels and expand to 32 steps. Omnitrix rejects cycles and permits reuse on separate branches. Child playbooks can contain branches, waits and retries. Each playbook can define its own ordered Error path with up to three distinct defensive actions. In the builder, choose **Add error path**, then **Add error action**. Drag actions within the Error path or use **Move earlier** and **Move later**. After retries are exhausted, Omnitrix rolls back the failed invocation and its descendants before trying the local Error path. If every Error action succeeds, the caller continues. Error actions support the same retry count and exponential backoff as regular actions. During backoff, the run retains earlier effects and resumes at the same Error action without replaying completed actions. Select an Error action with another action after it and choose **Add Error wait**. Set a delay from 1 to 3600 seconds and reorder the Wait within the Error path. A Wait preserves earlier effects and its scheduled resume time across restarts. Rollback during the pause cancels the remaining actions and removes the run’s active effects. If a conflict exhausts retries, Omnitrix rolls back the Error actions already applied and skips the remaining ones. A missing or failed Error path passes the failure to the caller, which rolls back its own scope before trying its Error path. Unhandled root failures roll back the full run. The same independent approval covers every Error path. Execution history shows the originating playbook, conflicts and rollbacks.

Choose **Add Error sub-workflow** to call a saved playbook on the Error path. Omnitrix checks the entire call graph for cycles, including Error paths, before saving. The called playbook runs its own conditions, waits, retries and Error path under the same approval. If it still fails, its effects and earlier actions on the calling Error path are rolled back before the failure passes up. A successful call continues the calling Error path in the saved order.

Choose **Add Error If / Else** to split the Error path after any shared Error actions. Set a case status, alert severity, or both. Select a node in either lane to configure its actions, waits, retries, or calls to saved playbooks. A nested playbook evaluates its own Error condition using the case details captured in the dry run. On failure, only the matching lane or the Else lane runs after rollback, under the original independent approval. The other lane is marked skipped. If the selected lane fails, rollback and failure propagation follow the same rules as an ordered Error path. Upgrade all app and response worker instances before authoring Error branches.

Choose **Add Error Merge** to join both Error lanes and add shared follow-ups. The shared steps run once after the selected lane succeeds, within the same invocation and approval. A lane failure leaves the follow-ups unrun. A follow-up failure rolls back the invocation's applied recovery effects before propagating to the caller. Use actions or saved playbook references distinct from those already on the Error path. Upgrade all app instances before authoring Error Merge workflows so they generate consistent dry runs.

Choose **Add Error Switch** for two or three ordered conditions and a Default lane. The first match in the approved preview selects the recovery lane. Default runs when none of the conditions match. All lanes can connect to Error Merge and use the same approval, audit, and rollback behavior as Error If/Else. Upgrade all app instances before authoring Error Switch workflows.

Select a branch action and choose **Add wait before this Error action** to pause within that branch. Select **Error Merge** and choose **Add wait after Error Merge** to pause before shared follow-ups. Waits use the original approval, and unselected branch waits are skipped. The worker persists the resume time and completed steps across restarts. Rolling back a waiting run cancels its remaining actions and removes its active effects.

Select a defensive action in an Error Switch lane or after Error Merge to configure up to three retries and an initial backoff of 1–300 seconds. The node shows the delay for each retry. A conflict retries only that action, under the original approval. If retries are exhausted, the worker rolls back earlier effects in that invocation before passing the failure to its caller. Rolling back during backoff cancels the pending retry.

In an Error Switch lane or after Error Merge, select **Sub-workflow** as the action and choose a saved workspace playbook. You can reuse a playbook across mutually exclusive lanes. Omnitrix resolves all references and checks for cycles before saving, including lanes that the current case would skip. The original independent approval covers the full chain. An unrecovered child failure rolls back the calling recovery path before passing to its caller.

A Sub-workflow called during recovery can run its own Error Switch. The dry run records the parent lane and the child's lanes separately, including calls from Merge. A child that recovers continues the caller's path. An unhandled failure rolls back the child's effects, then the caller rolls back its own recovery effects before passing the failure up. The dry run, run graph, and step audit retain the nested Error branch path.

1. Open **Response playbooks** on a case, select an action and duration, and run **Dry run**. The preview records an audit entry and binds the exact version, case revision and duration. The preview expires after 15 minutes.
2. Enter a reason and select **Request approval**. The request expires after 15 minutes if no reviewer decides. If the case revision changes, create a new preview.
3. A different reviewer opens the case and selects **Approve and execute** or **Reject**. Sequence approval queues the run in the same transaction as its audit entries. The worker rechecks the case revision and both users' response scopes before it applies the steps. Standalone actions take effect within the approval transaction.
4. A reviewer can select **Rollback**. The effect also ends automatically after its approved duration. Each action accepts a duration from 1 to 60 minutes. The expiry worker records automatic rollback and proposal expiry in the audit log.

Requests use the server-issued preview ID. Retrying the same request or decision preserves the existing run and avoids duplicate execution. A pending, queued, or active run occupies one slot per case and playbook. Workers claim queued sequences under a case lock. A lost connection rolls back the attempt and leaves the sequence available for another worker. Queued approvals have a five-minute execution window. Execution history records timeouts, changed case revisions, revoked access, and step conflicts. The effective case flags check the database deadline, so the action ends even if the expiry worker is temporarily delayed. Rollback removes the effect without overwriting case changes.

Preview, request, review, execution, expiry and rollback events use the existing append-only audit stream and external archive path. PostgreSQL backups include response state. Before bringing a recovered instance online, use the original deployment's identity configuration and verify the current case controls and external audit receipts.
