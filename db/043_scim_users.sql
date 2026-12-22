BEGIN;
CREATE TABLE omnitrix.scim_users (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    user_name text NOT NULL CHECK (length(user_name) BETWEEN 1 AND 255),
    active boolean NOT NULL DEFAULT false,
    role_value text NOT NULL DEFAULT '' CHECK (length(role_value) <= 128),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, subject)
);
CREATE UNIQUE INDEX scim_workspace_user_name ON omnitrix.scim_users (tenant, lower(user_name));
ALTER TABLE omnitrix.scim_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.scim_users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.scim_users
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT, DELETE ON omnitrix.scim_users TO omnitrix_app;
GRANT UPDATE (user_name, active, role_value, updated_at) ON omnitrix.scim_users TO omnitrix_app;
COMMIT;
