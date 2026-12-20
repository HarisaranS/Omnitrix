BEGIN;
CREATE TABLE omnitrix.oidc_flows (
    scope text NOT NULL,
    token_digest bytea NOT NULL,
    return_to text NOT NULL,
    nonce text NOT NULL,
    verifier text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope,token_digest)
);
CREATE INDEX oidc_flows_expiry ON omnitrix.oidc_flows (scope,expires_at);
CREATE TABLE omnitrix.oidc_sessions (
    scope text NOT NULL,
    token_digest bytea NOT NULL,
    subject text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope,token_digest)
);
CREATE INDEX oidc_sessions_expiry ON omnitrix.oidc_sessions (scope,expires_at);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['oidc_flows','oidc_sessions'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',name);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',name);
        EXECUTE format('CREATE POLICY identity_scope ON omnitrix.%I USING (scope=nullif(current_setting(''omnitrix.identity'',true),'''')) WITH CHECK (scope=nullif(current_setting(''omnitrix.identity'',true),''''))',name);
        EXECUTE format('GRANT SELECT,INSERT,DELETE ON omnitrix.%I TO omnitrix_app',name);
    END LOOP;
END $$;
COMMIT;
