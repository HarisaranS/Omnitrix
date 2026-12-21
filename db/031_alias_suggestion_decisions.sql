BEGIN;
CREATE TABLE omnitrix.alias_suggestion_decisions (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    actor text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved','rejected')),
    pair jsonb NOT NULL CHECK (jsonb_typeof(pair) = 'array' AND jsonb_array_length(pair) = 2),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'array' AND jsonb_array_length(evidence) = 2),
    reason text,
    entity_id text,
    CHECK ((decision='rejected' AND reason IS NOT NULL AND length(reason) BETWEEN 1 AND 500 AND entity_id IS NULL)
        OR (decision='approved' AND reason IS NULL AND entity_id IS NOT NULL)),
    PRIMARY KEY (tenant,id)
);
CREATE UNIQUE INDEX alias_suggestion_rejected_pair ON omnitrix.alias_suggestion_decisions (tenant,pair)
    WHERE decision='rejected';
CREATE INDEX alias_suggestion_rejected_first ON omnitrix.alias_suggestion_decisions (tenant,(pair->0))
    WHERE decision='rejected';
CREATE INDEX alias_suggestion_history ON omnitrix.alias_suggestion_decisions (tenant,created_at DESC,id DESC);
ALTER TABLE omnitrix.alias_suggestion_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.alias_suggestion_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.alias_suggestion_decisions
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT ON omnitrix.alias_suggestion_decisions TO omnitrix_app;
COMMIT;
