# SOC Copilot

SOC Copilot summarizes the opening alert event, up to ten explicitly linked case evidence records, and up to ten correlated events within 15 minutes in either direction. Each observation links to the exact source records. The summary identifies evidence gaps, caps the timeline, and reports the case revision used to generate it. Analysts can generate a fresh snapshot as evidence arrives.

The initial summarizer runs locally and composes fixed observations from normalized class, activity, and outcome fields. It does not send data to a model provider. Raw payloads, analyst notes, and free-form telemetry messages are excluded from summary generation. Authorized analysts can open the original event evidence from the citation. The summary describes observations for review and leaves case disposition and response actions under the existing analyst workflows.

## Upgrade

Apply this migration to an existing playbook-enabled database. Apply the [compliance migration](COMPLIANCE.md) before starting the current release.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/005_copilot.sql
```

## Permissions and feedback

Copilot requires case, alert, and event read permissions in the same tenant. Feedback also requires case write permission. An analyst can record one helpful or needs-review rating and an optional note per snapshot. Each analyst sees their own submitted feedback. Use a new snapshot to review a refreshed investigation.

The API stores immutable summaries and feedback separately from the case. The existing audit stream records summary creation, reads, and feedback ratings. Feedback notes are kept with the originating snapshot and excluded from audit export. Backup and restore verification includes both Copilot tables.

Summaries distinguish explicitly linked evidence, direct actor or device matches, and configured aliases. A summary generated before an evidence link was added is flagged for refresh.
