BEGIN;
CREATE TABLE omnitrix.setup_members (
    tenant text NOT NULL,
    subject text NOT NULL,
    role text NOT NULL CHECK (role IN ('analyst','viewer')),
    PRIMARY KEY (tenant,subject)
);
CREATE TABLE omnitrix.setup_collectors (
    tenant text NOT NULL,
    source text NOT NULL,
    provider text NOT NULL CHECK (provider IN ('webhook','entra','cloudtrail')),
    secret_ref text NOT NULL,
    stale_minutes integer NOT NULL CHECK (stale_minutes BETWEEN 1 AND 10080),
    credential_digest bytea,
    PRIMARY KEY (tenant,source),
    UNIQUE (tenant,credential_digest)
);
DO $$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['setup_members','setup_collectors'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',tbl);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',tbl);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=nullif(current_setting(''omnitrix.tenant'',true),''''))',tbl);
    END LOOP;
END $$;
GRANT SELECT, INSERT, DELETE ON omnitrix.setup_members TO omnitrix_app;
GRANT UPDATE (role) ON omnitrix.setup_members TO omnitrix_app;
GRANT SELECT, INSERT ON omnitrix.setup_collectors TO omnitrix_app;
GRANT UPDATE (credential_digest,secret_ref,stale_minutes) ON omnitrix.setup_collectors TO omnitrix_app;
COMMIT;
