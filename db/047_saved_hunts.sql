BEGIN;
CREATE TABLE omnitrix.saved_hunts (
    tenant text NOT NULL,
    provider text NOT NULL,
    subject text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    filters jsonb NOT NULL CHECK (jsonb_typeof(filters)='object'),
    PRIMARY KEY (tenant,provider,subject,id)
);
CREATE UNIQUE INDEX hunt_names ON omnitrix.saved_hunts (tenant,provider,subject,lower(name));
ALTER TABLE omnitrix.saved_hunts ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.saved_hunts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.saved_hunts
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT, DELETE ON omnitrix.saved_hunts TO omnitrix_app;
COMMIT;
