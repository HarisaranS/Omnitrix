BEGIN;
CREATE TABLE omnitrix.dashboard_presets (
    tenant text NOT NULL,
    team text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    settings jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
    PRIMARY KEY (tenant, team)
);
ALTER TABLE omnitrix.dashboard_presets ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.dashboard_presets FORCE ROW LEVEL SECURITY;
CREATE POLICY team_scope ON omnitrix.dashboard_presets USING (
    tenant = nullif(current_setting('omnitrix.tenant', true), '')
    AND team = nullif(current_setting('omnitrix.dashboard_team', true), '')
);
GRANT SELECT, INSERT ON omnitrix.dashboard_presets TO omnitrix_app;
GRANT UPDATE (revision, settings) ON omnitrix.dashboard_presets TO omnitrix_app;
COMMIT;
