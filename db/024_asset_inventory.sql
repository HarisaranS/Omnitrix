BEGIN;

CREATE TABLE omnitrix.assets (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    hostname text NOT NULL CHECK (length(hostname) BETWEEN 1 AND 253),
    ip inet,
    owner_name text NOT NULL CHECK (length(owner_name) BETWEEN 1 AND 160),
    criticality text NOT NULL CHECK (criticality IN ('low','medium','high','critical')),
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant, id)
);

CREATE TABLE omnitrix.asset_events (
    tenant text NOT NULL,
    asset_id uuid NOT NULL,
    event_id uuid NOT NULL,
    PRIMARY KEY (tenant, asset_id, event_id),
    FOREIGN KEY (tenant, asset_id) REFERENCES omnitrix.assets (tenant, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant, event_id) REFERENCES omnitrix.events (tenant, id) ON DELETE CASCADE
);
CREATE INDEX asset_events_event ON omnitrix.asset_events (tenant, event_id);

ALTER TABLE omnitrix.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.assets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.assets USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));

ALTER TABLE omnitrix.asset_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.asset_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.asset_events USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));

GRANT SELECT, INSERT ON omnitrix.assets, omnitrix.asset_events TO omnitrix_app;
GRANT UPDATE (hostname, ip, owner_name, criticality, revision, updated_at) ON omnitrix.assets TO omnitrix_app;
GRANT DELETE ON omnitrix.asset_events TO omnitrix_app;

COMMIT;
