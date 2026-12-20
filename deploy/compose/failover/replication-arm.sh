#!/bin/sh
set -eu
export PGPASSWORD="$(cat /run/secrets/db_admin_password)"
ready() {
  psql -XAt -v ON_ERROR_STOP=1 -c "$1"
}
attempt=0
until [ "$(ready "SELECT EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby' AND state='streaming')")" = t ]; do
    attempt=$((attempt+1))
    if [ "$attempt" -ge 45 ]; then echo "Standby is not streaming." >&2; exit 1; fi
    sleep 1
done
psql -X -v ON_ERROR_STOP=1 -c "ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (omnitrix_standby)'" -c 'SELECT pg_reload_conf()'
attempt=0
until [ "$(ready "SELECT EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby' AND sync_state='sync')")" = t ]; do
    attempt=$((attempt+1))
    if [ "$attempt" -ge 45 ]; then echo "Standby did not enter synchronous mode." >&2; exit 1; fi
    sleep 1
done
echo "Synchronous standby is ready."
