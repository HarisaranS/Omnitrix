# Omnitrix console review · 22 December 2026

## What the analyst needs to decide

At shift start, the analyst needs to see who owns the work, what will breach next, and whether telemetry is complete enough to trust the picture. During an investigation, the analyst needs to preserve context while following a finding to its original event, affected entity, decision, response and evidence. The lead needs a separate view of workload, detection effectiveness and gaps. An auditor needs a reproducible record of the decisions.

This review uses the product and service notes, the engineering blueprint, current console routes, local fixtures and public vendor documentation. Vendor documentation describes patterns. It does not demonstrate how well this installation performs at customer scale.

## Console structure · 23 December 2026

The navigation groups separate triage, investigation, detection and response, and platform administration. The desktop rail remembers its width independently for each user and workspace. Ctrl+K or Cmd+K opens the authorized tool list.

| View | Time and data scope | Next action |
| --- | --- | --- |
| Overview | Current case assignments and deadlines alongside the selected period’s receipts and alerts | Select a time bucket to inspect counts or open a receipt search. Select a case to investigate. |
| Sources | Alert counts by source in the selected period, plus current connector health | Open a source search for the same time bounds. Receipts and alert creation use different timestamps, so counts can differ. The chart indicates sampling or rule activity limits. |
| Coverage | Current rule mappings, independent of the dashboard time picker | Inspect a tactic and its mapped or uncovered techniques. Mapping does not establish that a rule ran successfully. |
| Analytics | Saved personal or team layout and period | Compare volume and timing, inspect bucket data and open full coverage. |
| Events | Event records or timeline and fields for the same hunt | Page through records or select a field or time bin to narrow the query. Back to previous hunt restores the earlier query. |
| Operations | Live detection queue and source status or quarantined records | Inspect connector health history or review a failed record before authorized replay. |
| Compliance | On-demand generation, schedule management or an opened report | Review linked evidence in the report viewer, download the report or return to the schedule. |

## Design system comparison

Reviewed the public forms and controls previews in the [Better Design catalog](https://better-design.com/design-systems). These are design references. Omnitrix keeps its own components and does not require a third-party theme or runtime.

| Preview | Useful pattern | Application in Omnitrix |
| --- | --- | --- |
| Graphite | Quiet dark surfaces and a clear hierarchy between primary and secondary actions | Use neutral panels for the queue and a distinct selection treatment. Keep important status visible in text. |
| Sharp Light | Light surfaces and restrained controls | Use a clear reading order for compliance reports, keyboard focus and explicit download actions. |
| Sharp Dark | Strong contrast for primary actions | Use a consistent blue for routine actions. Keep orange and red available for severity and destructive operations. |
| Telemetry | Compact controls and monospace details | Use aligned counts and timestamps in charts and queues. Keep long investigation notes in readable proportional text. |

A chart should expose its time range, unit and sample limits. A source pivot carries its filter and time bounds into Events. On narrow screens check that labels remain visible, controls wrap, and an analyst can switch between records and charts without retyping a query.

## Reference patterns and decisions

| Source | Pattern | Omnitrix decision |
| --- | --- | --- |
| [Wazuh dashboard queries](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/global-queries.html) | Separate visual analysis and record inspection | Keep hunt criteria and receipt times visible across records and field analysis. |
| [QRadar offense dashboards](https://www.ibm.com/docs/en/qradar-on-cloud?topic=dashboards-adding-offense-related-items-your-dashboard) | Offer focused views of assigned and recent work | Show explicit active-case counts and priority scores with links to the scoped queue. |
| [Elastic Detection & Response](https://www.elastic.co/docs/solutions/security/dashboards/detection-response-dashboard) | Connect high-priority alerts and cases to the people and hosts involved | Open the corresponding queue directly from a metric. Keep current workload independent of the historical reporting period. |
| [Splunk Mission Control](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/mission-control/overview-of-mission-control-in-splunk-enterprise-security) | Work findings, groups and investigations in an analyst queue | Preserve group actions for related alerts. Start priority searches with individual rows so grouping cannot conceal the order. |
| [Microsoft Defender incident investigation](https://learn.microsoft.com/defender-xdr/investigate-incident-cases) | Follow alerts, entities and attack relationships | Preserve a detail pane, back navigation and direct evidence links. Show a graph on request. |
| [Defender hunting results](https://learn.microsoft.com/en-gb/defender-xdr/advanced-hunting-query-results) | Inspect data and choose a visualization appropriate to the query | Prioritize field filtering and event context. Offer fixed UTC investigations and rolling time windows. |
| [Sentinel connector monitoring](https://learn.microsoft.com/azure/sentinel/monitor-data-connector-health) | Identify failures and changes to telemetry health | Separate permission checks, successful polls, actual event arrival and detection. |
| [Elastic rule gaps](https://www.elastic.co/docs/solutions/security/detect-and-alert/fill-rule-gaps) | Record intervals without successful detection execution | Separate ATT&CK rule mapping from proof that rules executed on a complete stream. |
| [Better Design catalog](https://better-design.com/design-systems) and [Sharp Light](https://better-design.com/design-systems/precision-light) | Evaluate recurring controls, typographic hierarchy, surface edges and states | Neutral backgrounds, explicit boundaries, restrained teal action colour, matching dark and light layouts. Avoid decorative glass over dense data. |
| [Carbon data tables](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines) | Keep actions close to the data and disclose secondary information on demand | Align repeated fields in compact rows. Retain the existing list and button semantics for keyboard navigation, nested groups and expandable scores. |

## Page review and next acceptance checks

The middle column describes the current workflow. The final column is future work.

| Page | Current analyst task | Next acceptance check |
| --- | --- | --- |
| Dashboards | Separate the current queue from period-specific detection, ingestion, severity, timing and ATT&CK widgets. Use team layouts. | Opening a rule, identity or host from a chart should preserve period and source through a round trip. |
| Alerts | Filter, rank, explain the score, expand related detections and open a case. | Save a named server-side filter and share it with authorized team members. Preserve the original grouping and cursor on return. |
| Cases | Open active, mine, unassigned, due or overdue work. Review tasks, owner, evidence, handoffs and closure. | Provide a shift handover report that records unresolved decisions, owner, next action and acknowledgement. |
| Notifications | Review personal handoffs and escalations and pivot to the case. | Distinguish acknowledged handoffs from read notifications and report delivery latency. |
| Events | Save private searches, narrow the receipt interval, pivot by source and inspect event evidence. Browse the archive separately. | Add pinned fields, case-linked snapshots, governed team sharing and archive retrieval cost estimates. |
| Assets | Review ownership and criticality and pivot to evidence. | Expose last observation, stale inventory and conflicting device identifiers. |
| Threat intel | Import and sync indicators, inspect matches and linked evidence. | Show source freshness, conflicting verdicts and expiry at the point of decision. |
| Rules | Author, dry-run, approve, suppress and map detections. | Show execution history, missed intervals and replay coverage before declaring a technique monitored. |
| Automation | Author playbooks, configure triggers, approve actions and inspect execution history. | Compare an execution with its approved dry run. |
| Operations | Inspect detection backlog, missing sources, ingestion lag, history and failed records. | Expose queue age percentiles, poll errors and dropped records by source, with drill-down to replay outcomes. |
| Compliance | Generate reports, manage schedules and review history and signed evidence. | Add an evidence completeness review that flags controls with no supporting records before export. |
| Setup | Manage roles, connectors, aliases, data policy and test ingestion. | Provide one provider inventory identifying guided setup, external runner requirements and available health checks. |

## Implemented workload contract

The case-workload endpoint requires case read access. A single tenant-scoped aggregate counts open and investigating cases, including records beyond the current page. My cases uses the authenticated subject. Unassigned means no owner. A deadline at or before the snapshot is overdue. Future deadlines through the next hour count as due soon. A missing deadline contributes to neither SLA bucket. Owner and deadline categories can overlap.

The dashboard timestamp applies to the workload snapshot. Selecting a metric queries the latest case state, so a concurrent assignment or a deadline crossing can change the result. Refresh recomputes the workload. Priority pagination carries the original reference time across pages. It does not freeze concurrent database edits. Compact rows switch back to stacked content when the investigation pane reduces available width.

## Release gates

- Verify counts on more than one page, confirm resolved cases leave active views, and check denied access and isolation across workspaces.
- Check the keyboard path from queue to source event and back. Verify mouse selection, narrow screens, both colour themes, empty states and recovery from a failed request.
- Before large deployments, benchmark tenant-specific queue and aggregate latency under sustained ingestion. Measure concurrent edits, storage pressure, recovery time and loss after failover with the intended infrastructure.
- Validate live provider scopes, sign-in, independent retention and incident notification delivery in the pilot. Local fixtures do not establish these guarantees.

## Hunting workflow and design choices

[Microsoft advanced hunting](https://learn.microsoft.com/en-us/windows/security/threat-protection/microsoft-defender-atp/advanced-hunting-overview) treats time scope as part of a query. [Elastic Timeline](https://www.elastic.co/docs/solutions/security/investigate/timeline) makes investigations reusable. [Splunk saved views](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/mission-control/manage-saved-views-to-display-findings-and-investigations-in-splunk-enterprise-security) demonstrate why a team's default workflow and an analyst's private query need separate controls.

Omnitrix stores a named filter definition, not an evidence snapshot. Start in Events, choose a receipt interval and run the search. Compare the applied interval with the editable fields before making a decision. Select a source or time bar to narrow the result set. Back to previous hunt restores the previous interval. Opening a row reveals the original event time and evidence. The chart uses receipt time because late arrivals can have substantially earlier event times.

Use Advanced query to combine up to 12 conditions, one per line. All conditions and simple filters apply together. Use `=` for exact text, `!=` for a different populated value and `~` for a case-insensitive literal substring. Missing fields do not match. Values may use JSON double quotes. Supported fields are `source`, `source_event_id`, `actor`, `message`, `class_uid`, `activity_id` and `status_id`. The limit is 2,048 UTF-8 bytes overall and 512 bytes per value. Run with Ctrl+Enter or Command+Enter. For example, try this in the local demo.

```text
message ~ sign-in
status_id = 2
```

The timeline and field explorer aggregate the full filtered interval before pagination. Inspect the top ten populated values per field, select a value to narrow the hunt or use the minus button to exclude it. The result list shows loaded rows and loaded alert counts separately. The aggregate request has a five-second database statement timeout. Narrow the interval if it times out. Each of the 24 time buckets includes its left edge and excludes its right edge. An empty bucket means no matching events were received during that interval. It does not prove the source was healthy. Cross-check Operations before inferring inactivity.

Each analyst can store 40 names per workspace and provider. Saved searches are private to that identity in the console. Database administrators can access the stored filters. Avoid credentials and secrets in names and filters. Creation and deletion record the hunt ID in the audit log. No raw results or query terms are added to these audit records. Deleting a hunt leaves underlying events, cases and evidence untouched.

## Command center

Dashboards opens first for users with operations access. Explicit evidence links take precedence. Other users start on their first permitted page. Case metrics require case read access and the receipt drill-down requires event read access. Team layouts and default periods still control analytical widgets.

- The workload strip counts current cases across the workspace. The priority list uses the first five active results from the priority-sorted queue. Use the case title to open the case or the active queue action to review the entire list.
- Analyst workload shows up to eight owners by active count and a separate unassigned row. Bars are relative to the largest workload, not a measure of analyst capacity. Zero-case staff are excluded.
- Select an alert or event bar to inspect the interval and its severity breakdown. The chart uses UTC buckets and includes a partial current bucket. The lifecycle averages and top rules stay tied to the selected period. Explore receipts opens event search for the selected receipt interval. Alerts created during a bucket can refer to earlier receipts, and search includes replays.
- Connector health counts all monitored source policies. Receipt freshness and collector poll state are independent and can overlap. The panel previews five sources with problems first. Operations provides the paginated details. The pending-event display is capped at the configured queue capacity with a plus sign when exceeded.
- Refresh updates the current workspace. Optional one-minute refresh pauses in hidden tabs and while editing a dashboard. Different panels query independently. Their timestamps can differ, particularly during ingestion or an analyst handoff.

## Incident investigation

Open a priority incident or select a case in Cases. With event and alert read access, the attack graph starts at the opening event. Select a connection to pivot, use Previous node to retrace a step, or use Case links to inspect attached records. Lines describe observed relationships and do not establish causality.

The timeline uses normalized event time. Linked only includes the opening event, direct evidence, sequence matches and events behind attached alerts. Related events are contextual observations within 15 minutes of the opening event in either direction. The graph and timeline share a bounded snapshot. A partial result warning means the view cannot be used as a complete evidence inventory.

Evidence links open separately to preserve the case. Use Notes & activity to record an observation or attach an event, Evidence files for forensic uploads, and Response actions for playbook previews, requests, approvals and rollback. Existing case permissions and approval checks apply.

## Detection engineering

Open Rules as an author. The workspace library groups the newest revision of each managed rule by testing and review state. The active count includes enabled published workspace rules only. A draft or rejection leaves the previous publication in effect. Repository rules remain in dashboard coverage.

Use New rule to match a single authentication or API event, or build two to five ordered OCSF steps. Each step combines its populated conditions. Choose the correlation key, time window and threshold for the earlier steps. One final event completes a sequence. Check the visual preview and select up to 16 techniques from the bundled Enterprise ATT&CK catalog.

Save a draft and run a historical test for one hour, one day or seven days. Inspect the interval, sample limit and evidence before interpreting the pre-suppression count. A completed test permits review even when it finds no matches. It creates no live alerts.

A separate reviewer can open Awaiting review, compare the proposed definition with the published version where available, and approve or reject it. To disable detection, draft a new version with Enable after publishing cleared and follow the same test and review process. The local demo assigns authoring to analyst and review to reviewer.

## SOAR automation

Open Automation with a response role. Playbooks combines up to two distinct case actions. Priority review marks a case for attention. Hold disposition temporarily prevents disposition and note edits. Both expire after the configured duration of 1–60 minutes. Each step independently checks case status and opening alert severity. These actions affect Omnitrix cases only.

Use Test on case for a manual dry run. Check which steps match and submit a reason for review. Alternatively, configure a case-open trigger for one severity. The server evaluates the conditions when a new case is created, including grouped cases, and queues an approval request under the trigger owner's identity. Existing cases are unaffected.

Approvals lists pending requests. A different reviewer can approve or reject. A stale case revision blocks execution. Execution history includes submitted requests, their original step outcomes and the current run state. Use the linked case timeline to inspect subsequent changes. An active run can be rolled back manually. The workspace history excludes standalone dry runs and child rows.

## Workflow and architecture review

The comparison was read-only. It covered the reference repository tree, selected client rendering and styling routines, incident workflow documentation, and server modules for dashboard health, prioritization, incident operations, response, job recovery and shift handover. The reference application was not run. Its reliability and security cannot be established from reading the code.

| Decision point | Omnitrix behavior | Verification still needed |
| --- | --- | --- |
| Start a shift | The command center distinguishes current work from period counts. Shift handover uses the active priority queue with owners, SLA state, holds, notes and links to the full case. | Acknowledged shift transfers, an immutable shift snapshot and an escalation policy for missed acknowledgements. |
| Assess volume | The severity chart stacks recorded alert counts. Event volume shows receipt counts. Keyboard focus and pointer hover inspect the same UTC intervals. Selecting a bucket keeps the selection for a hunt. | Large-tenant latency, source reconciliation during ingestion gaps, and late-arrival behavior at rollout volume. |
| Decide urgency | The score links to the case and its priority factors. The visible case ID disambiguates repeated names. | Validate weighting and false-positive rates with analysts using adjudicated incidents. |
| Discuss findings | Case discussion uses the existing note write path and audit event. The read projection selects only analyst notes within the authorized case and workspace. The newest page refreshes every 15 seconds while visible. Older history pauses polling. | Mentions, read receipts, threading and sign-off are outside the current discussion contract. |
| Manage evidence | Related activity stays separate from linked records. Case notes and evidence references share an investigation timeline. | Safe merge and split with evidence provenance, preserved custody and permission checks across every affected record. |
| Execute response | A preview is bound to the case revision. A different person approves. Case-local actions can roll back or expire. | Vendor actions require scoped credentials, target checks, provider acknowledgements, reconciliation after timeout and independently verified reversal. |
| Recover operations | Connector retries and replay are visible in Operations. The command center surfaces source and queue health. | Exercise host loss, backlog recovery, backup restoration and failover under representative sustained traffic before making availability commitments. |

Use Ctrl+K or Command+K to find permitted tools. The phone layout uses a scrollable navigation strip. Open a priority case and choose Case discussion to review analyst messages. Posting writes a permanent case note. Only discuss material appropriate for every authorized reader of the case.

### Reading the trend graph

When the layout includes both ingestion and detection, Security activity opens with a shared count axis for received events and generated alerts. Each point represents a UTC bucket. The lines connect discrete observations and do not estimate activity inside the interval. The last bucket may still be filling. Use Alert volume for the stacked severity distribution or Event volume for receipts alone. Expand changes the display size without changing the query. Select a point and choose Explore receipts to investigate events received during the selected interval. An alert can refer to evidence received earlier, so the two series need not peak together.

## Entity investigation review · 26 December 2026

The review compared documented workflows, without live access to vendor consoles. [Splunk Mission Control](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.6/mission-control/overview-of-mission-control-in-splunk-enterprise-security) describes findings entering an analyst queue. [Wazuh navigation](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/navigating-the-wazuh-dashboard.html) separates hunting, visualization and reporting. [Microsoft Defender](https://learn.microsoft.com/en-us/defender-xdr/investigate-attack-story) connects incident context to deeper investigation. [Elastic Security](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/view-analyze-risk-score-data) exposes entity risk alongside the evidence behind it.

Omnitrix keeps the selected assessment and its alert and case links in view. The analyst can answer one question at a time.

| View | Decision | Evidence |
| --- | --- | --- |
| Overview | Why did this hour stand out? | Hourly scoring reasons and activity counts |
| Risk factors | Which signals justify priority? | Five capped contributions and linked records over 24 hours |
| Baseline | Is this typical at this hour? | Prior 28 complete UTC days and activity by hour |
| Evidence | Which events should I inspect? | Retained examples with timestamps and direct event links |

The [scoring guide](deploy/UEBA.md) explains the difference between the hourly queue order and the entity score. Follow-up work includes analyst calibration, cross-source entity reconciliation, a history of score changes and testing keyboard focus through a complete investigation with operators.

## Case flow and collector setup · 27 December 2026

Use **Cases → Kanban** for a shift review. Each status has an independent server query and cursor. A plus sign marks a loaded count with another page available. Workload shortcuts apply to the active lanes. List view remains available for compact scanning and priority explanations. Select a case to bring up the investigation pane, expand it for graph work, then close to return to the card. Move work forward in **Response actions**. This keeps assignment history, revision checks, holds and closure evidence in the existing workflow. Dragging a card never changes a disposition.

Use **Connectors** to distinguish receipt freshness from provider polling. With workspace setup access, open **Manage connectors**. Give each collector instance its own source name and secret reference, including multiple collectors for a single provider. Store each new token before registering another instance. Search the inventory by provider or source, review the first retained event and follow the alert link when available. Use **Operations** to examine lag or failed deliveries. Opening an inventory entry does not grant additional access.

### Design references

- [Microsoft Defender incident queue](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/view-incidents-queue) and [Elastic cases](https://www.elastic.co/docs/explore-analyze/cases/manage-cases) informed the assignment and status filters.
- [QRadar offense selection](https://www.ibm.com/docs/en/qradar-on-cloud?topic=investigations-selecting-offense-investigate) and [Splunk pinned fields](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/mission-control/pin-fields-for-findings-and-investigations-in-splunk-enterprise-security) informed the short priority, ownership and deadline summary.
- [Wazuh connection states](https://documentation.wazuh.com/current/user-manual/agent/agent-management/agent-connection.html) informed the separation of delivery checks from provisioning.

## Inspector layout review · 27 December 2026

The alert queue offers priority and unlinked-case shortcuts. These use the existing server filters before pagination. The query sidebar in Events can be hidden without clearing its draft. Detection rule versions and the new rule editor share one inspector. The automation catalog remains beside a new playbook, and a manual run shows its selected case beside the response controls. The catalog and trigger endpoints load only in views that use them.

Workspace administrators can use the team directory search or select a live source while managing connectors to filter the registration inventory. Source polling pauses during management. The registration form keeps its existing one-time token handling. These changes grant no additional permissions.

The desktop inspector supports expansion and focus restoration. Narrow layouts show one pane at a time. Run the fixture suite with `OMNITRIX_TEST_REPEATED_SOURCES=1` to include repeated registration. The local read-only panel check uses `node web/test/localhost-workspaces.mjs` against the seeded localhost app. Select Chromium, Firefox or WebKit with `OMNITRIX_BROWSER` in lowercase. The admin checks in the fixture suite use disposable memberships.
