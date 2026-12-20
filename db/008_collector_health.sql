BEGIN;
CREATE TABLE omnitrix.collector_health (
    tenant text NOT NULL,
    source text NOT NULL,
    state text NOT NULL CHECK (state IN ('healthy','retrying','error')),
    error_code text,
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 4),
    reported_at timestamptz NOT NULL,
    last_success_at timestamptz,
    PRIMARY KEY (tenant, source)
);
ALTER TABLE omnitrix.collector_health ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.collector_health FORCE ROW LEVEL SECURITY;
CREATE POLICY collector_health_tenant ON omnitrix.collector_health
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT, UPDATE ON omnitrix.collector_health TO omnitrix_app;
COMMIT;
