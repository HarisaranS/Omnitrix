CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS alerts_provider_finding
    ON omnitrix.alerts (tenant,provider_source,provider_tenant,provider_finding_id,rule_id)
    WHERE provider_finding_id IS NOT NULL;

CREATE INDEX CONCURRENTLY IF NOT EXISTS events_endpoint_finding
    ON omnitrix.events (tenant,source,(normalized->'endpoint'->>'provider_tenant_id'),
        (normalized->'endpoint'->>'alert_id'),((normalized->>'time')::bigint) DESC,id DESC)
    WHERE normalized ? 'endpoint';

DO $$
BEGIN
    IF (SELECT count(*) FROM pg_index WHERE indisvalid AND indexrelid IN
        ('omnitrix.alerts_provider_finding'::regclass,'omnitrix.events_endpoint_finding'::regclass)) <> 2 THEN
        RAISE EXCEPTION 'Drop invalid Defender indexes concurrently and retry this migration';
    END IF;
END $$;
