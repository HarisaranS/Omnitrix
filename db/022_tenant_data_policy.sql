BEGIN;

CREATE TABLE omnitrix.tenant_data_policy (
    tenant text PRIMARY KEY,
    daily_events bigint NOT NULL CHECK (daily_events BETWEEN 0 AND 10000000000),
    daily_bytes bigint NOT NULL CHECK (daily_bytes BETWEEN 0 AND 1000000000000000),
    retention_days integer NOT NULL CHECK (retention_days BETWEEN 0 AND 3650)
);

CREATE TABLE omnitrix.tenant_ingestion_daily (
    tenant text NOT NULL,
    day date NOT NULL,
    accepted_events bigint NOT NULL CHECK (accepted_events >= 0),
    accepted_bytes bigint NOT NULL CHECK (accepted_bytes >= 0),
    PRIMARY KEY (tenant, day)
);

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['tenant_data_policy','tenant_ingestion_daily'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant = nullif(current_setting(''omnitrix.tenant'',true),''''))', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON omnitrix.%I TO omnitrix_app', name);
    END LOOP;
END $$;

-- Preserve alert seeds and explicitly linked case evidence. Their foreign keys
-- also prevent an expiry race with a newly added evidence link.
CREATE POLICY event_retention ON omnitrix.events AS RESTRICTIVE FOR DELETE TO omnitrix_app
    USING (
        processed_at IS NOT NULL
        AND received_at < (
            SELECT statement_timestamp() - policy.retention_days * interval '24 hours'
            FROM omnitrix.tenant_data_policy policy
            WHERE policy.tenant = events.tenant AND policy.retention_days > 0
        )
    );
GRANT DELETE ON omnitrix.events TO omnitrix_app;

COMMIT;
