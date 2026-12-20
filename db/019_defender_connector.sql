BEGIN;

ALTER TABLE omnitrix.setup_collectors DROP CONSTRAINT setup_collectors_provider_check;
ALTER TABLE omnitrix.setup_collectors ADD COLUMN defender_tenant_id text;
ALTER TABLE omnitrix.setup_collectors ADD CHECK ((provider='defender')=(defender_tenant_id IS NOT NULL));
ALTER TABLE omnitrix.setup_collectors ADD CHECK (provider IN ('webhook','entra','cloudtrail','defender'));

ALTER TABLE omnitrix.alerts
    ADD COLUMN provider_source text,
    ADD COLUMN provider_tenant text,
    ADD COLUMN provider_finding_id text,
    ADD CHECK (num_nonnulls(provider_source,provider_tenant,provider_finding_id) IN (0,3));

COMMIT;
