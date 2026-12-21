BEGIN;
CREATE TABLE omnitrix.case_closure_reports (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    case_revision integer NOT NULL CHECK (case_revision > 0),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    author text NOT NULL,
    disposition text NOT NULL CHECK (disposition IN ('confirmed','benign')),
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'array' AND jsonb_array_length(evidence) BETWEEN 2 AND 100),
    evidence_limited boolean NOT NULL,
    PRIMARY KEY (tenant,case_id,case_revision),
    UNIQUE (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);
ALTER TABLE omnitrix.case_closure_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_closure_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.case_closure_reports USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT, INSERT ON omnitrix.case_closure_reports TO omnitrix_app;
COMMIT;
