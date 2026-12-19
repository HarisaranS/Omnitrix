BEGIN;
CREATE TABLE omnitrix.responses (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    case_id uuid NOT NULL,
    playbook text NOT NULL CHECK (playbook IN ('hold_disposition', 'priority_review')),
    version int NOT NULL CHECK (version > 0),
    case_revision int NOT NULL CHECK (case_revision > 0),
    reason text NOT NULL DEFAULT '',
    duration_minutes int NOT NULL CHECK (duration_minutes BETWEEN 1 AND 60),
    requester text NOT NULL,
    reviewer text,
    state text NOT NULL DEFAULT 'previewed' CHECK (state IN ('previewed','pending','active','rejected','expired','rolled_back')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    approval_deadline timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '15 minutes'),
    active_until timestamptz,
    PRIMARY KEY (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id),
    CHECK (length(reason) <= 500 AND (reason <> '' OR state IN ('previewed','expired'))),
    CHECK (reviewer IS DISTINCT FROM requester),
    CHECK (state NOT IN ('active','rolled_back') OR (reviewer IS NOT NULL AND active_until IS NOT NULL))
);
CREATE INDEX case_response_history ON omnitrix.responses (tenant,case_id,created_at DESC,id DESC);
CREATE UNIQUE INDEX case_response_inflight ON omnitrix.responses (tenant,case_id,playbook)
    WHERE state IN ('pending','active');
CREATE INDEX response_approval_due ON omnitrix.responses (tenant,approval_deadline) WHERE state IN ('previewed','pending');
CREATE INDEX response_rollback_due ON omnitrix.responses (tenant,active_until) WHERE state='active';
ALTER TABLE omnitrix.responses ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.responses FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.responses
    USING (tenant = nullif(current_setting('omnitrix.tenant',true),''))
    WITH CHECK (tenant = nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT, INSERT ON omnitrix.responses TO omnitrix_app;
GRANT UPDATE (reviewer,state,active_until,reason,approval_deadline) ON omnitrix.responses TO omnitrix_app;
COMMIT;
