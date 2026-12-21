BEGIN;

ALTER TABLE omnitrix.setup_collectors DROP CONSTRAINT setup_collectors_provider_check;
ALTER TABLE omnitrix.setup_collectors
    ADD CHECK (provider IN ('webhook','entra','cloudtrail','defender','misp')),
    ADD COLUMN ioc_sync_started_at timestamptz,
    ADD COLUMN ioc_synced_at timestamptz,
    ADD COLUMN ioc_sync_count integer CHECK (ioc_sync_count BETWEEN 0 AND 5000);

GRANT UPDATE (ioc_sync_started_at,ioc_synced_at,ioc_sync_count) ON omnitrix.setup_collectors TO omnitrix_app;

COMMIT;
