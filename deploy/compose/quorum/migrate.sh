#!/bin/sh
set -eu
export PGPASSWORD="$(cat /run/secrets/db_admin_password)"
export PGCONNECT_TIMEOUT=2
i=0
until [ "$(psql -XAt -d postgres -c "SELECT EXISTS(SELECT FROM pg_stat_replication WHERE sync_state='sync' AND state='streaming')" 2>/dev/null)" = t ]; do
    i=$((i+1))
    [ "$i" -lt 90 ] || exit 1
    sleep 1
done
if [ "$(psql -XAt -d postgres -v ON_ERROR_STOP=1 -c "SELECT EXISTS(SELECT FROM pg_database WHERE datname='omnitrix')")" = f ]; then
    createdb omnitrix
fi
exec /bin/sh /opt/init-database.sh
