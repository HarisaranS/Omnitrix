#!/bin/sh
set -eu
export PATRONI_SUPERUSER_PASSWORD="$(cat /run/secrets/db_admin_password)"
export PATRONI_REPLICATION_PASSWORD="$(cat /run/secrets/db_replication_password)"
export PATRONI_POSTGRESQL_CONNECT_ADDRESS="$PATRONI_NAME:5432"
export PATRONI_RESTAPI_CONNECT_ADDRESS="$PATRONI_NAME:8008"
install -d -m 0700 -o postgres -g postgres /var/lib/postgresql/data/cluster
config=/opt/quorum/patroni.yml
if [ "${OMNITRIX_LAB_WATCHDOG:-}" = off ]; then
    config="$(mktemp)"
    sed 's/^  mode: required$/  mode: "off"/' /opt/quorum/patroni.yml > "$config"
    chown postgres:postgres "$config"
fi
exec gosu postgres patroni "$config"
