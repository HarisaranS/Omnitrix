BEGIN;
SET LOCAL lock_timeout='5s';
CREATE TABLE omnitrix.tenable_assets (
 tenant text NOT NULL, external_id uuid NOT NULL, asset_id uuid, fqdn text NOT NULL,
 PRIMARY KEY(tenant,external_id), UNIQUE(tenant,asset_id),
 FOREIGN KEY(tenant,asset_id) REFERENCES omnitrix.assets(tenant,id)
);
CREATE TABLE omnitrix.tenable_findings (
 tenant text NOT NULL, external_id uuid NOT NULL, plugin bigint NOT NULL, port int NOT NULL,
 protocol text NOT NULL, observed timestamptz NOT NULL, status text NOT NULL, finding_id uuid,
 PRIMARY KEY(tenant,external_id,plugin,port,protocol), UNIQUE(tenant,finding_id),
 FOREIGN KEY(tenant,external_id) REFERENCES omnitrix.tenable_assets(tenant,external_id),
 FOREIGN KEY(tenant,finding_id) REFERENCES omnitrix.findings(tenant,id)
);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['tenable_assets','tenable_findings'] LOOP
 EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=nullif(current_setting(''omnitrix.tenant'',true),''''))',t);
 END LOOP;
END $$;
GRANT SELECT,INSERT ON omnitrix.tenable_assets,omnitrix.tenable_findings TO omnitrix_app;
GRANT UPDATE(asset_id,fqdn) ON omnitrix.tenable_assets TO omnitrix_app;
GRANT UPDATE(observed,status,finding_id) ON omnitrix.tenable_findings TO omnitrix_app;
GRANT UPDATE(title,cvss) ON omnitrix.findings TO omnitrix_app;
CREATE INDEX asset_fqdn ON omnitrix.assets(tenant,lower(rtrim(hostname,'.')));
COMMIT;
