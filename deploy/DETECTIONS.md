# Tenant detection rules

Apply migrations [010](../db/010_detection_management.sql) and [011](../db/011_detection_suppression.sql) before starting upgraded API or detection workers. Run 011 outside an enclosing transaction so PostgreSQL can create the suppression index concurrently.

## Access and workflow

Grant `rules:author` or `rules:review` in the `detection_scopes` array of a direct analyst's tenant membership. Assign the permissions to separate people for normal operations. A person cannot decide their own draft even if they hold both permissions. Granting either scope enables the **Rules** workspace for that tenant. Repository-supplied rules still run alongside the tenant rules.

1. An author creates a rule draft. Select authentication or API activity and optionally specify an exact activity ID, status ID, and collector source. All configured conditions must match.
2. An author or reviewer runs a historical dry run. Select a lookback of 1–168 hours. The preview scans up to the 10,000 newest events received in that interval and links to up to 20 matches. It reports pre-suppression matches and indicates when the sample is limited. A dry run records the result for review and creates no alerts.
3. A different reviewer publishes or rejects the draft. Publishing requires a completed dry run for that version. A published replacement supersedes the prior version atomically. Workers pick up the new version on their next rule read. Events already processed stay processed.
4. Use **Draft next version** to change an approved definition. To disable a rule, clear **Enable after publishing** in the next version and follow the same review workflow. To restore an earlier definition, create a new draft with those settings. Existing alerts retain the version that produced them.

Definitions are immutable after a draft is saved. Reviewers can reject a draft to permit another version. The catalog supports up to 64 managed rules per tenant and preserves version history and audit records for draft creation, dry runs, publication, and rejection.

## Suppression

Set the interval to 1–1,440 minutes to allow one alert for each exact source and actor per rule version in each fixed UTC interval. Intervals are calculated from Unix epoch boundaries using the worker transaction time. Alerts near opposite sides of a boundary can occur close together. Events with missing actors remain individually alertable. Suppression affects alert creation while retaining the underlying events for search and investigations. Set the interval to 0 to disable suppression.

## Repeated failed sign-ins followed by success

Apply [migration 028](../db/028_signin_sequence.sql) outside an enclosing transaction before starting the upgraded workers. The built-in rule raises a high-severity alert when five failed OCSF logons precede a successful logon for the same exact actor and collector in a workspace. It uses event time and a ten-minute lookback. A prior success resets the sequence, and failures with the same timestamp as the triggering success are excluded.

A late failure can complete a sequence while its matching events remain in the active store. The worker creates one alert per triggering success and preserves the five failures that caused it to fire. Later arrivals leave existing evidence links intact. The alert shows all six events, and the case activity timeline links to the evidence. Retention preserves events linked to the alert.

## Managed event sequences

Apply [migration 029](../db/029_managed_sequences.sql) outside an enclosing transaction before starting upgraded workers. In **Rules**, choose **Event sequence**. Configure two to five ordered steps, a window of 1–1,440 minutes, and an OCSF class per step. Each step can filter by activity, status, and collector. Earlier steps require 1–20 events each. The final step matches one triggering event.

Choose a correlation key for the sequence. **Exact actor** uses the normalized actor string and is the default for existing rules. **Mapped identity** resolves source-qualified actor aliases. **Mapped device** resolves Defender device IDs scoped to the collector and Microsoft tenant. Configure aliases under **Setup → Entity aliases** or through [deployment configuration](INVESTIGATION.md). Mapped modes require a configured alias and correlate only aliases of the selected type. A multi-device event can qualify for several mapped devices, but each sequence is evaluated for a single device. Multiple aliases on one event count as one event. If several devices qualify for the same trigger, the lowest matching entity ID determines the evidence. Event timestamps must increase between steps, and the full sequence must fit inside the configured window. The evaluator works backward from the trigger and selects the latest qualifying events at each step. Sequences may overlap. Late arrivals can complete a sequence while the evidence is still retained. Each version raises at most one alert per triggering event, subject to its configured suppression policy. For mapped keys, suppression applies to the resolved entity across collectors. Alerts and case timelines preserve the selected evidence.

Historical dry runs apply the same step matching to the newest 10,000 events received in the selected lookback. They report matches before suppression and show the triggering event and earlier evidence for up to 20 examples. A different reviewer must approve the tested version before it runs on incoming data. Publishing does not launch a historical backfill. Use the same entity configuration on API and worker nodes. A dry run uses the active mappings when it runs. Existing alerts retain their stored evidence links after mapping changes.
