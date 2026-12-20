BEGIN;

CREATE TABLE omnitrix.detection_versions (
    tenant text NOT NULL,
    rule_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    definition jsonb NOT NULL,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','published','superseded','rejected')),
    author text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    tested_at timestamptz,
    last_dry_run jsonb,
    reviewer text CHECK (reviewer <> author),
    decided_at timestamptz,
    PRIMARY KEY (tenant, rule_id, version)
);
CREATE INDEX detection_catalog ON omnitrix.detection_versions (tenant,rule_id) WHERE version=1;
CREATE UNIQUE INDEX detection_one_draft ON omnitrix.detection_versions (tenant, rule_id) WHERE state='draft';
CREATE UNIQUE INDEX detection_one_published ON omnitrix.detection_versions (tenant, rule_id) WHERE state='published';
ALTER TABLE omnitrix.detection_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.detection_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY detection_tenant ON omnitrix.detection_versions
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT ON omnitrix.detection_versions TO omnitrix_app;
GRANT UPDATE (state, tested_at, last_dry_run, reviewer, decided_at) ON omnitrix.detection_versions TO omnitrix_app;

ALTER TABLE omnitrix.alerts
    ADD COLUMN suppression_source text,
    ADD COLUMN suppression_actor text,
    ADD COLUMN suppression_bucket bigint;
COMMIT;
