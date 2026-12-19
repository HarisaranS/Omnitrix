BEGIN;

CREATE POLICY archive_reader ON omnitrix.audit
    FOR SELECT TO omnitrix_archive USING (true);
CREATE TABLE omnitrix.audit_archived (
    audit_id bigint PRIMARY KEY REFERENCES omnitrix.audit (id),
    object_key text NOT NULL,
    version_id text NOT NULL,
    retain_until timestamptz NOT NULL,
    exported_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

GRANT USAGE ON SCHEMA omnitrix TO omnitrix_archive;
GRANT SELECT ON omnitrix.audit TO omnitrix_archive;
GRANT SELECT, INSERT ON omnitrix.audit_archived TO omnitrix_archive;

COMMIT;
