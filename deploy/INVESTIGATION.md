# Cross-source investigation

The **Entity timeline** is available from an alert and its case. It shows the alert event and up to 50 matching device observations and identity events within 15 minutes on either side of it, newest first. Each entry links to the normalized event and its retained evidence. Late arrivals can appear on refresh. Access requires both alert and event read permissions in the selected workspace.

## Configure verified aliases

Apply [021_endpoint_timeline.sql](../db/021_endpoint_timeline.sql) outside an enclosing transaction so PostgreSQL can create the device index concurrently. Use identical mappings on each API replica.

Workspace administrators can create, edit, or delete groups under **Setup → Entity aliases** after applying [migration 030](../db/030_workspace_aliases.sql). Enter the stable entity ID and its exact connector aliases. Identity aliases use the exact source and normalized actor. Entra uses the user object ID and CloudTrail uses the AWS principal ARN when available, or the principal ID otherwise. Map an AWS role session only when you can attribute the exact identity to the entity. Defender aliases use the exact collector source and Defender for Endpoint device ID together with the originating Microsoft tenant ID. The Defender source can be registered in workspace Setup or configured statically.

```json
{
  "entities": [{
    "tenant": "example",
    "id": "operations-analyst",
    "aliases": [
      {"source": "entra", "actor": "c436b1fe-74f8-443f-b3d6-b255dc38095c"},
      {"source": "aws-cloudtrail", "actor": "arn:aws:iam::123456789012:user/analyst"},
      {"source": "defender", "device_id": "defender-device-id", "provider_tenant_id": "27a2794b-5be3-4357-8400-cd8b30bf6333"}
    ]
  }]
}
```

Each entity accepts 2–16 aliases. A workspace supports up to 128 groups created in Setup. An alias belongs to at most one entity in each workspace. Create, edit, and delete operations record the actor, entity ID, revisions, and alias counts in the audit log. ISO 27001 evidence exports include these audit entries.

You can also provision aliases through protected deployment configuration under `entities`, as shown above. Those groups appear read-only in Setup and reserve their IDs and aliases. If a later deployment change conflicts with a workspace group, that workspace group becomes inactive until an administrator edits or removes it or the deployment conflict is resolved. Use the same deployment configuration on all API and worker nodes. Database-backed changes take effect on the next lookup. Stored alert and case evidence links remain available after alias changes.

Map a device to an identity only when you can verify the association. Hostnames and display names are shown for context and are not used as join keys. The timeline evaluates all stable device IDs on a Defender alert; an event that matches multiple aliases appears once. A matched event does not expand the timeline into other entities.

Without a verified mapping, the timeline shows exact same-source actor or Defender device ID matches. Defender matches also require the same Microsoft tenant. A Defender observation without a stable device ID remains available as alert evidence. Mappings apply at read time to retained events, including observations collected before this upgrade. Reads are audited and new Copilot summaries use the same correlation rules.

### Review observed aliases

Workspace administrators can open **Setup → Entity aliases → Review alias suggestions**. Omnitrix samples up to 2,000 recent retained events received in the past seven days and lists up to 50 suggestions. A pair must come from different collectors. Identity suggestions use the exact normalized actor. Defender suggestions use the exact device ID within the same Microsoft tenant. Matching text is a review signal. Open both evidence links and verify the association before approving.

Approval creates a workspace entity or adds the unassigned alias to its existing editable group. Omnitrix rechecks the original observations, workspace, and current assignments at approval time. Deployment-configured groups and groups that already conflict are excluded. Successful approval records the evidence event IDs and entity revision in the audit log. Suggestions themselves do not change rule matches or investigation results.

Apply [migration 031](../db/031_alias_suggestion_decisions.sql) to enable rejection and **Alias decision history**. To dismiss a suggestion, open its review, select **Reject alias suggestion**, and record a reason. Omnitrix stores the two exact source-qualified aliases, so the same pair stays dismissed until an administrator reopens it, even when it appears in new events or in the opposite order. Other collector pairs remain eligible for review. Approval is the step that creates or updates an alias mapping.

The history shows the reviewer, decision time, linked observations, and the rejection reason or approved entity. It records decisions made after migration 031. Earlier approvals remain in the audit log. History preserves observation identifiers and labels when the underlying event is no longer retained.

Apply [migration 032](../db/032_reopen_alias_suggestions.sql) to reopen a rejected pair from **Alias decision history**. An administrator must provide a reason. The history keeps the original rejection and records a separate reopening decision linked to it. Reopened pairs can reappear when eligible observations are retained. They return to review, and rule dry runs use them only after an administrator approves the suggestion.

Apply [migration 033](../db/033_rollback_alias_approvals.sql) to roll back an approval from **Alias decision history**. An administrator supplies a reason. Rollback removes the aliases added by that approval. A group created by the approval is removed if it has no aliases left. Approval and rollback remain linked in the audit history.

Rollback requires the entity revision written by the approval. If someone edited the entity afterward, use the entity editor to review and remove the appropriate aliases without overwriting subsequent changes. Migration 033 enables rollback for earlier approvals where the audit record and current two-alias group prove that approval created the group. Earlier additions without a recorded alias delta require a manual edit. An eligible pair can return to review after rollback.

Subsequent rule dry runs use the resulting mappings. Stored alert and case evidence keeps its original event links.

Before approving or rolling back in Setup, select **Preview impact**. It compares enabled published and draft mapped-sequence rule versions against the same sample of up to 2,000 workspace events received in the past 24 hours. A gain or loss means a triggering event starts or stops matching the rule before suppression. Each affected rule shows counts and links to up to five examples in each direction, including earlier matching events. The preview reads the proposed mappings and historical evidence without saving either an alias change or a rule dry run. Existing entity revision and conflict checks still apply when the change is confirmed.
