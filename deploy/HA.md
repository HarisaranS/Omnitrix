# Omnitrix failover

Two application replicas can share one PostgreSQL primary. Caddy checks each replica's readiness and routes traffic to a surviving replica. Readiness requires a writable database. Detection and expiry workers can run across replicas or as dedicated processes. Jobs use PostgreSQL row locks, durable queues, and unique keys to preserve progress across worker loss.

## Upgrade

Apply the identity schema after migration 006. Drain old instances during the upgrade. Browser sessions created by the earlier in-memory implementation require one fresh sign-in.

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/007_identity_failover.sql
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

The Compose topology runs on one host and uses one gateway. A production HA deployment can place replicas on separate hosts or failure domains behind a redundant load balancer and a managed PostgreSQL cluster with a writable-primary endpoint. The application also accepts an appropriate multi-host PostgreSQL DSN with `target_session_attrs=read-write`. Qualify primary promotion, recovery objectives, and regional failure against the intended provider. The local database drill verifies restart and reconnect.

Gateway retries apply to safe reads. Clients retry interrupted ingestion with the same source event IDs. For an ambiguous case write, reload the case and check its revision before deciding whether to submit again.

## Verification

The local OIDC test starts sign-in on one API replica, shuts it down, finishes the signed callback on another, and uses the resulting cookie on a replacement replica. The Compose drill stops one API replica with its colocated worker, verifies new intake and case work through the surviving replica, restarts PostgreSQL, and verifies that earlier event acknowledgements and disposition records survive. The local gateway uses synthetic accounts. [Caddy upstream health and retry behavior](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
