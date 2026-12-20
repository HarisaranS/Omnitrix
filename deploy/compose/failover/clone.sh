#!/bin/sh
# Clone into a separate directory. The old timeline remains on disk.
set -eu
umask 077
source_node="${1:?source node required}"
case "$source_node" in db|db-standby) ;; *) exit 1 ;; esac
root=/var/lib/postgresql/data
passfile="$root/.omnitrix-replication.pgpass"
printf '%s:5432:replication:omnitrix_replication:%s\n' "$source_node" "$(cat /run/secrets/db_replication_password)" > "$passfile"
chown postgres:postgres "$passfile"
chmod 600 "$passfile"
stage="$(mktemp -d "$root/rebuild.XXXXXX")"
chown postgres:postgres "$stage"
su-exec postgres pg_basebackup -D "$stage" -R -X stream --checkpoint=fast -w -d \
    "host=$source_node user=omnitrix_replication passfile=$passfile application_name=omnitrix_standby connect_timeout=5"
test -s "$stage/PG_VERSION"
test -f "$stage/standby.signal"
printf '%s\n' "${stage##*/}" > "$root/.omnitrix-cluster.new"
mv "$root/.omnitrix-cluster.new" "$root/.omnitrix-cluster"
