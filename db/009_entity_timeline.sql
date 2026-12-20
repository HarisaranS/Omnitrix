-- Keep intake available while indexing existing events for source-qualified actor lookup.
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_source_actor_time
    ON omnitrix.events (tenant, source, (normalized->>'actor'), ((normalized->>'time')::bigint) DESC, id DESC)
    WHERE normalized->>'actor' IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid = 'omnitrix.events_source_actor_time'::regclass AND indisvalid
    ) THEN
        RAISE EXCEPTION 'Drop the invalid events_source_actor_time index concurrently and retry this migration';
    END IF;
END $$;
