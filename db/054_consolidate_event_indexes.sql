-- Run outside a transaction after 053. Verify the replacement indexes before
-- retiring redundant non-unique expression indexes. No event rows are removed.
CREATE INDEX CONCURRENTLY IF NOT EXISTS actor_across_sources ON omnitrix.events
    (tenant,entity_actor,event_ms,id) WHERE entity_actor IS NOT NULL;
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_index WHERE indexrelid IN (
        'omnitrix.actor_observations'::regclass,'omnitrix.signin_observations'::regclass,
        'omnitrix.actor_across_sources'::regclass) AND indisvalid AND indrelid='omnitrix.events'::regclass) <> 3 THEN
        RAISE EXCEPTION 'Repair the replacement lookup indexes before consolidation';
    END IF;
END $$;
DROP INDEX CONCURRENTLY IF EXISTS omnitrix.events_source_actor_time;
DROP INDEX CONCURRENTLY IF EXISTS omnitrix.signin_sequence_lookup;
DROP INDEX CONCURRENTLY IF EXISTS omnitrix.events_actor_time;
DROP INDEX CONCURRENTLY IF EXISTS omnitrix.managed_sequence_lookup;
