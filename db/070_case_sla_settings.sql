BEGIN;

CREATE TABLE omnitrix.case_sla_settings (
    tenant text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    critical integer NOT NULL CHECK (critical BETWEEN 1 AND 43200),
    high integer NOT NULL CHECK (high BETWEEN 1 AND 43200),
    medium integer NOT NULL CHECK (medium BETWEEN 1 AND 43200),
    low integer NOT NULL CHECK (low BETWEEN 1 AND 43200)
);
ALTER TABLE omnitrix.case_sla_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_sla_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.case_sla_settings
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT, UPDATE (revision, critical, high, medium, low)
    ON omnitrix.case_sla_settings TO omnitrix_app;

COMMIT;
