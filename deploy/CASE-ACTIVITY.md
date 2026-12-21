# Case activity timeline

Apply [016_case_activity.sql](../db/016_case_activity.sql) and [017_case_activity_audit_index.sql](../db/017_case_activity_audit_index.sql) before upgrading the application. Run migration 017 outside an enclosing transaction so PostgreSQL can build the audit index concurrently.

Open a case and expand **Activity timeline**. The feed shows newest activity first, with older entries available by pagination. It brings together the opening alert and event, analyst and disposition notes, assignments and handoffs, SLA escalation, playbook lifecycle changes, and Slack and Jira delivery transitions. A successful Jira delivery includes the issue link. Playbook entries include the run reference, so repeated runs can be distinguished.

Analysts with case write access can append notes and link existing evidence using a workspace link or record UUID. Use **Permanent alert link** or **Permanent event link** in the corresponding detail view. Links are checked in the case's tenant. The opening alert and event are linked automatically, and supplemental links are deduplicated. Existing case disposition and approval workflows still control case state. Notes and links are append-only case evidence, including on a closed case.

The timeline requires case read access. Event and alert references also require the permissions to read those records. External delivery activity is visible to direct analysts with case coordination access. The feed uses the existing case, handoff, playbook, and audit records so earlier activity appears where recorded. Existing cases with an older disposition note show its latest stored text. Changes made after this migration preserve note snapshots.

## Investigation tasks

Apply [migration 034](../db/034_case_tasks.sql) to add the **Investigation tasks** checklist. Analysts can create and edit tasks, complete them, and reopen them. Analysts with case coordination access can assign tasks to direct workspace analysts. Revision checks protect changes made by other analysts. Task actions record the actor and a task snapshot in the timeline and appear as audit evidence in compliance exports. Teams can maintain up to 64 tasks per case.

The checklist tracks investigative work independently of disposition. The case timeline, graph, and Copilot summary use persisted detection-sequence evidence even after identity or device alias mappings change.

## Structured closure reports

Apply [migration 035](../db/035_case_closure_reports.sql). Select a resolved disposition and enable **File a closure report**. Enter findings and actions taken, with optional impact, root cause, and follow-up. The disposition and report save together. Omnitrix snapshots up to 100 existing case evidence links, including the opening alert, triggering event, explicit links, and sequence events. Readers see only links permitted by their workspace scopes.

Open **Closure reports** to review the filed revisions. Reopening or closing a case again preserves previous reports and their event links. Each filing also appears in the case timeline and compliance audit evidence. Existing case disposition clients and Jira sync can continue to update state through their current workflows.
