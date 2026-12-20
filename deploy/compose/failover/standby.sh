#!/bin/sh
set -eu
root=/var/lib/postgresql/data
if ! test -e "$root/.omnitrix-fenced" && ! test -f "$root/.omnitrix-cluster" && ! test -s "$PGDATA/PG_VERSION"; then
    /bin/sh /opt/failover/clone.sh db
fi
exec /bin/sh /opt/failover/start-node.sh
