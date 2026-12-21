BEGIN;
CREATE TABLE omnitrix.dashboard_layouts (
    tenant text PRIMARY KEY,
    revision integer NOT NULL CHECK (revision > 0),
    default_range text NOT NULL CHECK (default_range IN ('24h', '7d')),
    widgets jsonb NOT NULL CHECK (jsonb_typeof(widgets) = 'array'),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
ALTER TABLE omnitrix.dashboard_layouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.dashboard_layouts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.dashboard_layouts
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT ON omnitrix.dashboard_layouts TO omnitrix_app;
GRANT UPDATE (revision, default_range, widgets, updated_at) ON omnitrix.dashboard_layouts TO omnitrix_app;
COMMIT;
