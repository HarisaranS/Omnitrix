BEGIN;

CREATE TABLE omnitrix.case_deliveries (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    case_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('slack','jira')),
    destination text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','working','retrying','delivered','failed')),
    attempt integer NOT NULL DEFAULT 0,
    available_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reconcile boolean NOT NULL DEFAULT false,
    error_code text,
    issue_key text,
    issue_url text,
    PRIMARY KEY (tenant,id),
    UNIQUE (tenant,case_id,kind),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);
CREATE INDEX case_delivery_queue ON omnitrix.case_deliveries (tenant,available_at,id)
    WHERE state IN ('pending','working','retrying');
ALTER TABLE omnitrix.case_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY case_delivery_tenant ON omnitrix.case_deliveries
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT,INSERT ON omnitrix.case_deliveries TO omnitrix_app;
GRANT UPDATE (state,attempt,available_at,reconcile,error_code,issue_key,issue_url)
    ON omnitrix.case_deliveries TO omnitrix_app;

COMMIT;
