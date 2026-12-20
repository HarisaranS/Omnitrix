-- Index the device collection in retained Defender observations without rewriting them.
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_endpoint_timeline_devices
    ON omnitrix.events USING gin ((normalized->'endpoint'->'devices') jsonb_path_ops)
    WHERE normalized ? 'endpoint';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid = 'omnitrix.events_endpoint_timeline_devices'::regclass AND indisvalid
    ) THEN
        RAISE EXCEPTION 'Drop the invalid events_endpoint_timeline_devices index concurrently and retry this migration';
    END IF;
END $$;
