# Quorum-based PostgreSQL HA

The local profile models three failure domains with three PostgreSQL/Patroni nodes and three etcd voters. HAProxy selects the writable Patroni leader and closes pooled connections to a demoted node. Omnitrix retains its existing database schema and connection handling. Patroni uses etcd majority leases, strict synchronous replication, timeline checks and pg_rewind. Loss of quorum causes leader demotion. Without a synchronous partner the write path can stall to protect acknowledged data.

## Local fault lab

Use a fresh Compose project. Do not attach the disposable drill to an existing PostgreSQL deployment. Install Docker Compose, Python 3, Apache htpasswd and the repository Go toolchain.

```sh
lab="$(mktemp -d)"
python3 deploy/compose/init-local.py --database-ha --directory "$lab/config"
export OMNITRIX_PORT=48186
export OMNITRIX_UPSTREAM="app:8080 app-standby:8080"
docker compose -f compose.yaml -f compose.quorum.yaml --env-file "$lab/config/compose.env" \
  -p omnitrix-quorum --profile ha up --build --wait
bash deploy/compose/quorum/drill.sh "$lab/config" omnitrix-quorum
```

The drill stops the active PostgreSQL node and its paired etcd voter. After replacement and rejoin, it disconnects the new leader from the quorum network while keeping its storage network attached. It checks each node's PostgreSQL role directly, verifies the isolated node cannot start a read-write transaction when a replacement is available, then restores the link and checks the former primary rejoins as a streaming standby. Existing and fresh signed OIDC sessions, event replay, new ingestion and case disposition are checked in both scenarios.

The lab uses distinct containers and networks on one Docker host. Its watchdog is disabled because a watchdog could reset the shared host. The partition drill exercises Patroni's process-driven demotion. It does not qualify fencing during an operating-system hang or hypervisor pause.

## Deploy across real hosts

Put each database node and DCS voter in an independent failure domain. The checked-in Patroni configuration requires watchdog fencing by default. Provide a supported watchdog device to each PostgreSQL host and verify activation and expiry on that host before accepting traffic. Replace the lab's DNS names with stable private node addresses, configure TLS and authenticated peer/client access for etcd, and restrict the Patroni API and PostgreSQL replication and client endpoints to their intended networks. Assign each node persistent storage and independent credentials. Do not expose the lab's internal cleartext endpoints.

Provide at least two database routers that select the Patroni primary, a redundant client endpoint for those routers, and redundant HTTPS gateways for Omnitrix. Mount Omnitrix's restricted PostgreSQL URL with TLS verification and a writable routing endpoint. Run the managed Omnitrix profile across independent hosts with identical OIDC and tenant configuration. Enable backups and monitor etcd quorum, watchdog readiness, replication lag, and role changes. Validate host loss, zone loss and watchdog fencing with the intended storage and network.

[Patroni synchronous replication](https://patroni.readthedocs.io/en/latest/replication_modes.html) · [Patroni watchdog fencing](https://patroni.readthedocs.io/en/latest/watchdog.html)
