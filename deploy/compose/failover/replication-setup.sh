#!/bin/sh
set -eu
export PGPASSWORD="$(cat /run/secrets/db_admin_password)"
export OMNITRIX_REPLICATION_PASSWORD="$(cat /run/secrets/db_replication_password)"
psql -X -v ON_ERROR_STOP=1 <<'SQL'
\getenv replication_password OMNITRIX_REPLICATION_PASSWORD
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname='omnitrix_replication') AS create_role \gset
\if :create_role
CREATE ROLE omnitrix_replication LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE
    PASSWORD :'replication_password';
\endif
SQL
