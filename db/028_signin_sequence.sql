-- Build the lookup index without blocking intake writes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS signin_sequence_lookup
    ON omnitrix.events (tenant,source,(normalized->>'actor'),(normalized->>'status_id'),((normalized->>'time')::bigint),id)
    WHERE normalized->>'class_uid'='3002' AND normalized->>'activity_id'='1'
        AND coalesce(normalized->>'actor','')<>'';

BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_index WHERE indexrelid='omnitrix.signin_sequence_lookup'::regclass AND indisvalid) THEN
        RAISE EXCEPTION 'Drop the invalid signin_sequence_lookup index concurrently and retry this migration';
    END IF;
END $$;
CREATE TABLE omnitrix.alert_sequence_events (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    alert_id uuid NOT NULL,
    event_id uuid NOT NULL,
    PRIMARY KEY (tenant,alert_id,event_id),
    UNIQUE (tenant,id),
    FOREIGN KEY (tenant,alert_id) REFERENCES omnitrix.alerts (tenant,id),
    FOREIGN KEY (tenant,event_id) REFERENCES omnitrix.events (tenant,id)
);
CREATE INDEX alert_sequence_event ON omnitrix.alert_sequence_events (tenant,event_id);
ALTER TABLE omnitrix.alert_sequence_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.alert_sequence_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.alert_sequence_events
    USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT, INSERT ON omnitrix.alert_sequence_events TO omnitrix_app;
COMMIT;
