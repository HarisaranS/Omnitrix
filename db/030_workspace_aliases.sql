BEGIN;

CREATE TABLE omnitrix.workspace_entities (
    tenant text NOT NULL,
    id text NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
    aliases jsonb NOT NULL CHECK (jsonb_typeof(aliases) = 'array' AND jsonb_array_length(aliases) BETWEEN 2 AND 16),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (tenant,id)
);
ALTER TABLE omnitrix.workspace_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.workspace_entities FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.workspace_entities
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));

GRANT SELECT, INSERT, DELETE ON omnitrix.workspace_entities TO omnitrix_app;
GRANT UPDATE (aliases,revision) ON omnitrix.workspace_entities TO omnitrix_app;

COMMIT;
