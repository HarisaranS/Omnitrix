BEGIN;
CREATE TABLE omnitrix.case_artifacts (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    id uuid NOT NULL,
    filename text NOT NULL CHECK (length(filename) BETWEEN 1 AND 180),
    acquisition_note text NOT NULL CHECK (length(acquisition_note) <= 1000),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    byte_count integer NOT NULL CHECK (byte_count BETWEEN 1 AND 4194304),
    payload bytea NOT NULL CHECK (octet_length(payload) = byte_count),
    uploaded_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);
CREATE INDEX case_artifacts_case ON omnitrix.case_artifacts (tenant,case_id,created_at DESC,id);
ALTER TABLE omnitrix.case_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_artifacts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.case_artifacts USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT, INSERT ON omnitrix.case_artifacts TO omnitrix_app;
COMMIT;
