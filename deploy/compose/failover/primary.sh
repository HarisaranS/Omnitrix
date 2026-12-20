#!/bin/sh
set -eu
if test -e "$PGDATA/.omnitrix-fenced"; then
    echo "This former primary is fenced. Rebuild it from the promoted primary before rejoining." >&2
    exit 1
fi
exec docker-entrypoint.sh postgres -c hba_file=/opt/failover/pg_hba.conf -c wal_keep_size=256MB
