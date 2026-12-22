# Dashboards, backups, and release recovery

## Dashboards

Open **Dashboards** as a direct tenant analyst. Ingestion shows live and replayed receipts. Detection shows alert volume by severity and mean delay from durable receipt to alert creation. The detail table also shows mean source-event-to-receipt lag for live traffic. These measures describe the Omnitrix pipeline and use hourly or daily UTC buckets. The current bucket is partial. Each view scans up to the newest 25,000 receipts and 25,000 alerts in the selected window and marks incomplete series. Use **Operations** for current queue depth, source freshness, and missing-data alerts.

Expand **Detection and resolution times** to view the lifecycle averages and sample counts. Detection measures the original normalized event timestamp to the alert timestamp. It omits replayed events and source timestamps later than the alert. Disposition measures the opening alert to the current recorded case resolution. It includes confirmed and benign cases, omits open or reopened cases and cases without a resolution timestamp, and excludes replayed events. Both use the same bounded alert cohort and selected UTC period as the detection dashboard. The disposition metric describes case workflow timing, which may differ from containment or recovery time.

Apply [migration 041](../db/041_dashboard_layouts.sql) to persist workspace layouts. In **Dashboards**, workspace administrators with dashboard access can select **Customize dashboard** to show or hide widgets, move them, set their width, and choose a default period. **Save layout** publishes those settings to the current workspace. **Restore default layout** saves the original widget arrangement and period. The period menu on the dashboard applies to the current view. Narrow screens display widgets in one column while preserving the saved order.

A layout save records `setup.dashboard_layout_changed` in the workspace audit trail. If another administrator saved first, reload their saved layout before editing again. Backups and restores include the layout table with forced workspace row isolation.

### Team presets

Apply [migration 042](../db/042_dashboard_presets.sql) and configure `dashboard_teams` in the deployment configuration. Deploy the same configuration on every replica. Each team lists existing direct analysts in its workspace. Team IDs may repeat in different workspaces.

```json
{
  "dashboard_teams": [
    {"tenant": "example", "id": "triage", "members": ["analyst-oidc-subject"]}
  ]
}
```

In **Dashboards**, choose a team and select **Customize dashboard**. Enter a new preset name to save a layout or use the existing name to update it. Select **Set as team default** to make the current preset the starting layout for teammates without a saved selection. The console remembers your last selection in the current browser for this account, workspace, and team. The layouts and team defaults are stored in PostgreSQL. **Workspace dashboard** opens the shared workspace layout. Team members can edit, rename, duplicate, and delete their team's presets. Renaming the default keeps it as the default. A duplicate starts with the same layout and leaves the existing default in place. To delete the default, set another preset as the default first. Deletes require confirmation. Workspace administration does not confer membership in other dashboard teams.

Select a team preset and choose **Export preset JSON** to download its name and layout. To copy it into another team where you are a member, switch teams and choose **Import preset JSON**. Imports accept version 1 files, validate the layout, and reject duplicate names regardless of case. Importing creates a new preset and preserves the destination team's default.

## Scheduled backups

Install [the backup service](omnitrix-backup.service) and [timer](omnitrix-backup.timer) on a trusted backup host. Install a PostgreSQL client with a supported server major version and GnuPG. Place `postgres_release.py` and `restore_drill.py` together under `/opt/omnitrix/deploy`. Provision an `omnitrix-backup` system user, an encrypted off-host storage destination mounted at the backup directory, and a filesystem-private GnuPG keyring with the recipient's public key. Keep the recovery private key on the separately secured restore host.

Set these values in `/etc/omnitrix/backup.env`.

| Setting | Purpose |
| --- | --- |
| `OMNITRIX_BACKUP_SOURCE` | libpq service name for the Omnitrix database |
| `PGSERVICEFILE` and `PGPASSFILE` | Private deployment-managed connection configuration and credentials |
| `OMNITRIX_BACKUP_DIR` | Absolute private directory on the backup volume, such as `/var/lib/omnitrix-backup/sets` |
| `OMNITRIX_GPG_HOME` | Absolute private directory containing the imported public key |
| `OMNITRIX_BACKUP_RECIPIENT` | Full fingerprint verified out of band |
| `OMNITRIX_BACKUP_SCHEMA_VERSION` | Actual applied migration number, currently 43 |

The backup database role needs read access to every Omnitrix table and sequences, including forced row-level-security tables. Use a dedicated backup identity with the required row-security bypass and no application write role. The dump streams directly into GnuPG and is published only after both commands succeed. A checksum and schema manifest accompany the encrypted archive. The dump retains schema and grants and excludes ephemeral OIDC sessions and flows. Back up deployment configuration, secret references, and collector checkpoints through the deployment's recovery process. PostgreSQL role definitions are cluster-wide and must be provisioned on a new restore cluster before restoring. [PostgreSQL SQL dump documentation](https://www.postgresql.org/docs/current/backup-dump.html)

Enable the timer with `systemctl enable --now omnitrix-backup.timer`. Run the service once and check that a complete backup appears. Monitor timer failures and the age of the most recent successful artifact. Set off-host retention and run regular restores. Daily logical backups can restore the database to the captured snapshot. Use PostgreSQL base backups and WAL archiving for recovery between snapshots when your recovery-point target requires it.

## Upgrade rehearsal

Use a backup artifact from trusted storage and a separate empty database reserved for the rehearsal. On the restore host, set `OMNITRIX_GPG_HOME` to the private recovery keyring. Use private encrypted scratch storage for the temporary decrypted archive.

```sh
python3 deploy/postgres_release.py rehearse \
  --artifact /secure/backups/omnitrix-backup-directory \
  --target-service rehearsal --target-database omnitrix_rehearsal \
  --scratch /secure/restore-scratch --through 23
```

The command checks the target database name and emptiness, verifies the archive checksum and decryption, restores in one transaction, and applies contiguous forward migrations from the recorded backup version. Only the rehearsal target receives changes. Keep it isolated from production provider credentials and outbound integrations. If a migration fails, inspect the clone and repeat in a fresh target. Some migrations build indexes concurrently and run outside an enclosing transaction.

Start the candidate app with the rehearsal database and verify readiness, sign-in, tenant isolation, intake, detection, and case work. Before live deployment, keep the previous binary or image digest and runtime configuration, record the database version, take a fresh encrypted backup, and confirm tested recovery. Drain workers and pause writers for a restore-based cutover. Apply only forward migrations approved in rehearsal. Test a canary before enabling workers and traffic across replicas. Update the backup job's recorded schema version after migration succeeds.

## Roll back

For a compatible upgrade, switch the application image and matching configuration back after verifying the older binary against the upgraded schema in rehearsal. Keep the live database and its newer writes. For an incompatible migration, keep the failed database intact and restore the pre-upgrade backup into a separate empty database.

```sh
python3 deploy/postgres_release.py restore \
  --artifact /secure/backups/omnitrix-pre-upgrade-backup \
  --target-service rollback --target-database omnitrix_rollback \
  --scratch /secure/restore-scratch
```

Point the previous application version at the restored database and verify it with writers paused. Restore-based rollback returns to the snapshot. Reconcile collector checkpoints, post-snapshot records, and already delivered Slack/Jira requests before resuming workers or traffic. Restore ephemeral identity state by signing in again. Never direct two writable deployments at the same workload during cutover. The restore helper refuses to write into a populated target and does not run down migrations.
