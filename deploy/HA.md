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

The drill confirms which gateway answered, stops the preferred gateway, and checks the surviving gateway. It establishes a signed OIDC session using a local test provider, then fences and stops the database primary before promoting the synchronized standby. It verifies that the application reconnects, that the old session still works, that a fresh signed login succeeds, and that event replay and case updates work on the promoted database.

Promotion is operator-triggered in this lab. The old primary remains fenced after promotion. The promoted node accepts writes without a synchronous partner until another standby is provisioned. Rebuild the former primary from the new primary before rejoining it. Keep the database on the test host and leave the original primary stopped after the drill.

## Production topology

Run the gateways and APIs in separate failure domains behind a redundant external load balancer. Configure a managed PostgreSQL HA cluster or a provisioned primary election and fencing system, with a writable-primary endpoint or the tested multi-host DSN. The local lab has one Docker host and one entry proxy. Validate host or zone loss and the desired recovery objectives in your deployment.

Gateway retries apply to safe reads. Clients retry interrupted ingestion with the same source event IDs. For an ambiguous case write, reload the case and check its revision before submitting again. [Caddy upstream health and retry behavior](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
