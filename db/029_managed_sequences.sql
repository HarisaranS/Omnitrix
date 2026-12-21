-- Support bounded actor and event-time lookups across collectors.
CREATE INDEX CONCURRENTLY IF NOT EXISTS managed_sequence_lookup
    ON omnitrix.events (tenant,(normalized->>'actor'),((normalized->>'time')::bigint),id)
    WHERE coalesce(normalized->>'actor','')<>'';

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_index WHERE indexrelid='omnitrix.managed_sequence_lookup'::regclass AND indisvalid) THEN
        RAISE EXCEPTION 'Drop the invalid managed_sequence_lookup index concurrently and retry this migration';
    END IF;
END $$;
