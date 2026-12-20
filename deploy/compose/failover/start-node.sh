#!/bin/sh
set -eu
root=/var/lib/postgresql/data
if test -f "$root/.omnitrix-cluster"; then
    cluster="$(cat "$root/.omnitrix-cluster")"
    case "$cluster" in rebuild.*) ;; *) exit 1 ;; esac
    export PGDATA="$root/$cluster"
fi
if test -e "$root/.omnitrix-fenced" || test -e "$PGDATA/.omnitrix-fenced"; then
    echo "PostgreSQL node is fenced." >&2
    exit 1
fi
exec docker-entrypoint.sh postgres -c hba_file=/opt/failover/pg_hba.conf -c wal_keep_size=256MB
