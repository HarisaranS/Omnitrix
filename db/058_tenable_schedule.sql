BEGIN;
CREATE TABLE omnitrix.tenable_schedule(
 tenant text PRIMARY KEY, minutes int NOT NULL, started timestamptz, finished timestamptz,
 success timestamptz, next_run timestamptz, failures int NOT NULL DEFAULT 0,
 status text NOT NULL DEFAULT 'waiting', reason text NOT NULL DEFAULT '',
 requested boolean NOT NULL DEFAULT false, run_id uuid
);
ALTER TABLE omnitrix.tenable_schedule ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.tenable_schedule FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.tenable_schedule USING(tenant=nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT,INSERT,UPDATE ON omnitrix.tenable_schedule TO omnitrix_app;
CREATE INDEX tenable_unmatched ON omnitrix.tenable_assets(tenant,external_id) WHERE asset_id IS NULL;
COMMIT;
