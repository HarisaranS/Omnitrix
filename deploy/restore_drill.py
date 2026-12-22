#!/usr/bin/env python3
"""Take a consistent PostgreSQL backup and verify it in an empty database."""

import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp
import time

TABLES = {
    "scim_users": "tenant,id",
    "dashboard_presets": "tenant,team",
    "dashboard_layouts": "tenant",
    "events": "tenant,id",
    "event_terms": "tenant,term,received_at,event_id",
    "alerts": "tenant,id",
    "collector_health": "tenant,source",
    "detection_versions": "tenant,rule_id,version",
    "cases": "tenant,id",
    "evidence_signing_history": "issuer,key_id",
    "evidence_signing_revocations": "issuer,key_id",
    "trust_signing_revocations": "issuer,key_id",
    "trust_signing_history": "issuer,key_id",
    "evidence_signing_active": "issuer",
    "case_artifacts": "tenant,id",
    "case_closure_reports": "tenant,case_id,case_revision",
    "case_tasks": "tenant,case_id,id",
    "case_task_activity": "tenant,case_id,id",
    "case_activity": "tenant,id",
    "case_assignments": "tenant,case_id,revision",
    "case_notifications": "tenant,id",
    "case_deliveries": "tenant,id",
    "jira_sync": "tenant,case_id",
    "jira_comments_seen": "tenant,case_id,remote_id",
    "jira_comment_outbox": "tenant,activity_id",
    "tenant_data_policy": "tenant",
    "tenant_ingestion_daily": "tenant,day",
    "event_archive": "tenant,id",
    "assets": "tenant,id",
    "asset_events": "tenant,asset_id,event_id",
    "threat_indicators": "tenant,kind,value,feed",
    "event_ioc_matches": "tenant,event_id,kind,value,feed",
    "alert_sequence_events": "tenant,alert_id,event_id",
    "alias_suggestion_decisions": "tenant,id",
    "workspace_entities": "tenant,id",
    "setup_members": "tenant,subject",
    "setup_collectors": "tenant,source",
    "connector_history": "tenant,id",
    "source_watch": "tenant,source",
    "failed_records": "tenant,id",
    "responses": "tenant,id",
    "copilot_summaries": "tenant,id",
    "copilot_feedback": "tenant,summary_id,actor",
    "audit": "id",
    "audit_archived": "audit_id",
}


def db_env(service):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", service):
        raise RuntimeError("use libpq service names for the source and target")
    env = dict(os.environ, PGSERVICE=service, PGCONNECT_TIMEOUT="10")
    env.pop("PGDATABASE", None)
    return env


def query(connection, sql):
    return subprocess.check_output(
        ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", sql],
        env=db_env(connection),
        text=True,
    ).strip()


def fingerprints(connection, snapshot=None):
    results = {}
    for table, order in TABLES.items():
        command = ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", "SET TIME ZONE 'UTC'"]
        if snapshot:
            command += ["-c", "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
                        "-c", f"SET TRANSACTION SNAPSHOT '{snapshot}'"]
        command += ["-c", f"SELECT to_jsonb(t)::text FROM omnitrix.{table} t ORDER BY {order}"]
        with subprocess.Popen(command, env=db_env(connection), stdout=subprocess.PIPE) as process:
            digest = hashlib.sha256()
            count = 0
            for row in process.stdout:
                digest.update(row)
                count += 1
            if process.wait() != 0:
                raise RuntimeError(f"could not fingerprint {table}")
            results[table] = (count, digest.hexdigest())
    return results


def assert_empty_target(target):
    if query(target, "SELECT to_regnamespace('omnitrix') IS NULL") != "t":
        raise RuntimeError("restore target already contains an Omnitrix schema")
    if query(target, """
        SELECT NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema')
            AND nspname NOT LIKE 'pg_%')
        AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)
    """) != "t":
        raise RuntimeError("restore target must be an empty disposable database")


def main():
    source = os.environ["OMNITRIX_BACKUP_SOURCE"]
    target = os.environ["OMNITRIX_RESTORE_TARGET"]
    output = Path(mkdtemp(prefix="omnitrix-restore-", dir=os.environ.get("OMNITRIX_BACKUP_DIR")))
    backup = output / "backup.dump"
    assert_empty_target(target)

    started = time.monotonic()
    with subprocess.Popen(
        ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1"],
        env=db_env(source), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as owner:
        try:
            owner.stdin.write("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();\n")
            owner.stdin.flush()
            snapshot = owner.stdout.readline().strip()
            if not snapshot or any(ch not in "0123456789ABCDEFabcdef-" for ch in snapshot):
                raise RuntimeError("could not export the source snapshot")
            subprocess.run(
                ["pg_dump", "--format=custom", "--schema=omnitrix", "--exclude-table-data=omnitrix.oidc_flows",
                "--exclude-table-data=omnitrix.oidc_sessions", "--snapshot", snapshot, "--file", str(backup)],
                env=db_env(source), check=True,
            )
            expected = fingerprints(source, snapshot)
        finally:
            owner.stdin.close()
    backup_seconds = time.monotonic() - started

    started = time.monotonic()
    subprocess.run(
        ["pg_restore", "--exit-on-error", "--single-transaction", "--dbname", "service=" + target, str(backup)],
        env=db_env(target), check=True,
    )
    actual = fingerprints(target)
    if actual != expected:
        raise RuntimeError(f"restore mismatch: {[table for table in TABLES if actual[table] != expected[table]]}")
    checks = query(target, """
        SELECT count(*) = 41 AND bool_and(relrowsecurity AND relforcerowsecurity)
          FROM pg_class WHERE relnamespace = 'omnitrix'::regnamespace
            AND relname IN ('events', 'event_terms', 'alerts', 'cases', 'audit', 'responses', 'copilot_summaries', 'copilot_feedback', 'oidc_flows', 'oidc_sessions',
                'case_assignments', 'case_notifications', 'case_deliveries', 'setup_members', 'setup_collectors', 'connector_history', 'source_watch', 'failed_records', 'collector_health', 'detection_versions', 'case_activity', 'jira_sync', 'jira_comments_seen', 'jira_comment_outbox', 'tenant_data_policy', 'tenant_ingestion_daily', 'event_archive','assets','asset_events','threat_indicators','event_ioc_matches','alert_sequence_events','workspace_entities','alias_suggestion_decisions','case_tasks','case_task_activity','case_closure_reports','case_artifacts','dashboard_layouts','dashboard_presets','scim_users')
    """)
    privileges = query(target, """
        SELECT has_table_privilege('omnitrix_archive','omnitrix.audit','SELECT')
        AND NOT has_table_privilege('omnitrix_app','omnitrix.audit','SELECT')
        AND has_column_privilege('omnitrix_app','omnitrix.audit','evidence_id','SELECT')
        AND NOT has_column_privilege('omnitrix_app','omnitrix.audit','details','SELECT')
        AND has_column_privilege('omnitrix_app','omnitrix.alerts','triage_case_id','UPDATE')
        AND has_column_privilege('omnitrix_app','omnitrix.setup_collectors','ioc_synced_at','UPDATE')
        AND NOT has_table_privilege('omnitrix_archive','omnitrix.events','SELECT')
        AND has_table_privilege('omnitrix_app','omnitrix.evidence_signing_history','SELECT')
        AND has_table_privilege('omnitrix_app','omnitrix.evidence_signing_history','INSERT')
        AND NOT has_any_column_privilege('omnitrix_app','omnitrix.evidence_signing_history','UPDATE')
        AND NOT has_table_privilege('omnitrix_app','omnitrix.evidence_signing_history','DELETE')
        AND has_column_privilege('omnitrix_app','omnitrix.evidence_signing_active','key_id','UPDATE')
        AND has_table_privilege('omnitrix_app','omnitrix.evidence_signing_revocations','SELECT')
        AND has_table_privilege('omnitrix_app','omnitrix.evidence_signing_revocations','INSERT')
        AND NOT has_any_column_privilege('omnitrix_app','omnitrix.evidence_signing_revocations','UPDATE')
        AND NOT has_table_privilege('omnitrix_app','omnitrix.evidence_signing_revocations','DELETE')
        AND has_table_privilege('omnitrix_app','omnitrix.trust_signing_history','SELECT')
        AND has_table_privilege('omnitrix_app','omnitrix.trust_signing_history','INSERT')
        AND NOT has_any_column_privilege('omnitrix_app','omnitrix.trust_signing_history','UPDATE')
        AND NOT has_table_privilege('omnitrix_app','omnitrix.trust_signing_history','DELETE')
        AND has_table_privilege('omnitrix_app','omnitrix.trust_signing_revocations','SELECT')
        AND has_table_privilege('omnitrix_app','omnitrix.trust_signing_revocations','INSERT')
        AND NOT has_any_column_privilege('omnitrix_app','omnitrix.trust_signing_revocations','UPDATE')
        AND NOT has_table_privilege('omnitrix_app','omnitrix.trust_signing_revocations','DELETE')
    """)
    identity_empty = query(target, """
        SELECT NOT EXISTS (SELECT FROM omnitrix.oidc_flows)
        AND NOT EXISTS (SELECT FROM omnitrix.oidc_sessions)
    """)
    if identity_empty != "t":
        raise RuntimeError("restore unexpectedly contained active identity state")
    if checks != "t" or privileges != "t":
        raise RuntimeError("restored row security or grants did not match the release requirements")
    print(f"Backup {backup_seconds:.2f}s. Restore and verify {time.monotonic()-started:.2f}s.")
    for table, (count, digest) in actual.items():
        print(f"{table} rows={count} sha256={digest}")
    print(f"Backup retained in {backup}")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Restore drill failed: {type(error).__name__}", file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(error, file=sys.stderr)
        sys.exit(1)
