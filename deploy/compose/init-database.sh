#!/bin/sh
set -eu

export PGPASSWORD="$(cat /run/secrets/db_admin_password)"
schema_state="$(psql -XAt -v ON_ERROR_STOP=1 -c "
  SELECT CASE
    WHEN to_regnamespace('omnitrix') IS NULL THEN 'empty'
    WHEN to_regclass('omnitrix.oidc_sessions') IS NOT NULL
      AND to_regclass('omnitrix.devices') IS NOT NULL
      AND to_regclass('omnitrix.finding_history') IS NOT NULL
      AND to_regclass('omnitrix.tenable_findings') IS NOT NULL
      AND to_regclass('omnitrix.tenable_schedule') IS NOT NULL
      AND to_regclass('omnitrix.behavior_windows') IS NOT NULL
      AND to_regclass('omnitrix.case_sla_settings') IS NOT NULL
      AND EXISTS (SELECT FROM pg_index WHERE indexrelid=to_regclass('omnitrix.response_execution_queue') AND indisvalid)
      AND EXISTS (SELECT FROM information_schema.columns WHERE table_schema='omnitrix'
        AND table_name='responses' AND column_name='resume_at')
      AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('omnitrix.authored_playbooks')
        AND conname='authored_playbooks_error_path_limit' AND convalidated)
      AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('omnitrix.responses')
        AND conname='responses_expanded_step_limit' AND convalidated)
      AND EXISTS (SELECT FROM pg_index WHERE indexrelid=to_regclass('omnitrix.behavior_pending') AND indisvalid)
      AND (SELECT count(*) FROM pg_index WHERE indexrelid IN (to_regclass('omnitrix.actor_observations'),
          to_regclass('omnitrix.signin_observations'),to_regclass('omnitrix.behavior_work'),to_regclass('omnitrix.actor_across_sources')) AND indisvalid)=4
      AND EXISTS (SELECT FROM information_schema.columns
      WHERE table_schema='omnitrix' AND table_name='audit' AND column_name='evidence_id') THEN 'ready'
    ELSE 'incomplete'
  END")"
case "$schema_state" in
  ready) exit 0 ;;
  empty) ;;
  *) echo "Omnitrix database needs operator migration or recovery before startup." >&2; exit 1 ;;
esac

# Pass restricted role credentials via psql's quoted variables, never shell-expanded SQL.
export OMNITRIX_DB_PASSWORD="$(cat /run/secrets/db_app_password)"
export OMNITRIX_ARCHIVE_PASSWORD="$(cat /run/secrets/db_archive_password)"
psql -X -v ON_ERROR_STOP=1 <<'SQL'
\getenv app_password OMNITRIX_DB_PASSWORD
\getenv archive_password OMNITRIX_ARCHIVE_PASSWORD
CREATE ROLE omnitrix_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD :'app_password';
CREATE ROLE omnitrix_archive LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD :'archive_password';
SQL
unset OMNITRIX_DB_PASSWORD OMNITRIX_ARCHIVE_PASSWORD

for migration in /omnitrix-migrations/[0-9][0-9][0-9]_*.sql; do
    psql -X -v ON_ERROR_STOP=1 -f "$migration"
done
