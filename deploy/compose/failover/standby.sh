#!/bin/sh
set -eu
umask 077
passfile=/var/lib/postgresql/replication.pgpass
printf 'db:5432:replication:omnitrix_replication:%s\n' "$(cat /run/secrets/db_replication_password)" > "$passfile"
chown postgres:postgres "$passfile"
chmod 600 "$passfile"
if ! test -s "$PGDATA/PG_VERSION"; then
    stage="$(mktemp -d /var/lib/postgresql/data/basebackup.XXXXXX)"
    chown postgres:postgres "$stage"
    su-exec postgres pg_basebackup -D "$stage" -R -X stream --checkpoint=fast -w -d \
        "host=db user=omnitrix_replication passfile=$passfile application_name=omnitrix_standby"
    mv "$stage" "$PGDATA"
fi
exec docker-entrypoint.sh postgres -c hba_file=/opt/failover/pg_hba.conf
