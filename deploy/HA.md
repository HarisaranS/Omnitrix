# Omnitrix failover

Two application replicas can share one PostgreSQL primary. Caddy checks each replica's readiness and routes traffic to a surviving replica. Readiness requires a writable database. Detection and expiry workers can run across replicas or as dedicated processes. Jobs use PostgreSQL row locks, durable queues, and unique keys to preserve progress across worker loss.

## Upgrade

Apply the identity, collector health, entity timeline, detection management, and case coordination migrations after migration 006. Drain old instances during the upgrade. Browser sessions created by the earlier in-memory implementation require one fresh sign-in.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/007_identity_failover.sql -f db/008_collector_health.sql -f db/009_entity_timeline.sql -f db/010_detection_management.sql -f db/011_detection_suppression.sql -f db/012_case_coordination.sql -f db/013_case_integrations.sql -f db/014_tenant_setup.sql -f db/015_ingestion_reliability.sql -f db/016_case_activity.sql -f db/017_case_activity_audit_index.sql -f db/018_jira_sync.sql -f db/019_defender_connector.sql -f db/020_defender_evidence_indexes.sql -f db/021_endpoint_timeline.sql -f db/022_tenant_data_policy.sql -f db/023_event_archive.sql -f db/024_asset_inventory.sql -f db/025_alert_triage_groups.sql -f db/026_threat_intelligence.sql -f db/027_misp_sync.sql -f db/028_signin_sequence.sql -f db/029_managed_sequences.sql -f db/030_workspace_aliases.sql -f db/031_alias_suggestion_decisions.sql -f db/032_reopen_alias_suggestions.sql -f db/033_rollback_alias_approvals.sql -f db/034_case_tasks.sql -f db/035_case_closure_reports.sql -f db/036_case_artifacts.sql -f db/037_evidence_signing_rotation.sql -f db/038_evidence_signing_revocation.sql -f db/039_trust_signing_rotation.sql -f db/040_trust_signing_revocation.sql -f db/041_dashboard_layouts.sql -f db/042_dashboard_presets.sql -f db/043_scim_users.sql -f db/044_authored_playbooks.sql -f db/045_multistep_playbooks.sql -f db/046_compliance_schedules.sql -f db/047_saved_hunts.sql -f db/048_response_triggers.sql -f db/049_compliance_frameworks.sql -f db/050_audit_log.sql -f db/051_audit_action.sql -f db/052_behavior.sql -f db/053_event_lookups.sql -f db/054_consolidate_event_indexes.sql
```

Configure all API replicas with the same issuer, client ID, shared database, tenant access configuration, and public HTTPS origin. A sign-in can start on one replica and complete on another. Callback state is consumed once. A replica failure after state consumption but before session creation requires restarting sign-in. Sessions use opaque cookies with database-stored digests. The backup and restore drill excludes ephemeral sign-in state and sessions so restored instances require a fresh sign-in.

## Start the HA profile locally

For an existing private local workspace, refresh the generated gateway configuration after migrating. It preserves credentials. A new workspace can initialize normally.

```sh
python3 deploy/compose/init-local.py --refresh-gateway
OMNITRIX_UPSTREAM='app:8080 app-standby:8080' \
  docker compose --env-file .omnitrix-local/compose.env --profile ha up --build --wait
```

For a managed HTTPS deployment, use the same upstream setting with `-f compose.production.yaml --profile ha`. For dedicated processing, combine it with `OMNITRIX_MODE=server`, `--profile workers`, and a worker replica count. Budget database connections for all processes.

## Redundant gateway and database failover lab

Use a fresh configuration directory and a dedicated Compose project. This lab stores synthetic data and deliberately fences its original PostgreSQL primary. It uses two Caddy gateways behind one local entry proxy, two application replicas, and PostgreSQL physical streaming replication. The lab waits for synchronous replication before starting the application. The app database URL uses both hosts and selects a writable target.

```sh
lab="$(mktemp -d)"
python3 deploy/compose/init-local.py --directory "$lab/config" --database-ha
export OMNITRIX_PORT=48182
export OMNITRIX_UPSTREAM="app:8080 app-standby:8080"
docker compose -f compose.yaml -f compose.failover.yaml --env-file "$lab/config/compose.env" \
  -p omnitrix-failover --profile ha up --build --wait
bash deploy/compose/failover/drill.sh "$lab/config" omnitrix-failover
```

The drill stops the preferred gateway and confirms that requests move to the surviving gateway. It then runs two consecutive database outages. In each cycle a signed OIDC session is established before stopping the current primary. The drill checks that the existing session and a fresh sign-in work after promotion, acknowledged events replay as duplicates, saved dispositions survive, and new ingestion and case updates succeed. It also checks that the rebuilt node is read-only and streaming synchronously.

The host-side controller holds a single-writer lock and watches Docker's container state. It promotes only after Docker confirms that the old primary has exited and the volume fence causes its normal entrypoint to reject restart. A database query timeout or a network failure alone cannot trigger promotion. The controller makes a physical base backup into a fresh directory on the former primary's volume, preserves the old timeline, and allows the node to rejoin from the new directory in recovery. It restores synchronous replication and waits for the rebuilt standby to flush the promotion-period WAL before arming the next failover.

For a continuously supervised disposable lab, launch the controller separately in the foreground:

```sh
bash deploy/compose/failover/controller.sh "$lab/config" omnitrix-failover
```

Run the drill or the standalone controller for a project. The drill starts and stops its own controller. A controller interrupted during transition leaves a marker and refuses to resume automatically. Inspect which node is writable and verify the fence before recovery. The remaining primary temporarily runs without a synchronous partner during rebuild. Old timeline directories are retained, so allow space for a full copy on each rebuild.

## Production topology
See [quorum-based multi-host HA](MULTI-HOST.md) for a three-node PostgreSQL and etcd topology and the network partition drill.


Run the gateways and APIs in separate failure domains behind a redundant external load balancer. Configure a managed PostgreSQL HA cluster or a provisioned primary election and fencing system, with a writable-primary endpoint or the tested multi-host DSN. The local lab has one Docker host, one entry proxy, and a host-side controller that requires Docker control-plane access. Validate host or zone loss and the desired recovery objectives in your deployment.

Gateway retries apply to safe reads. Clients retry interrupted ingestion with the same source event IDs. For an ambiguous case write, reload the case and check its revision before submitting again. [Caddy upstream health and retry behavior](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
