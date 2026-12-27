-- The FK check for each keyword does an exact (tenant,id) lookup.
-- A plan cached during initial empty-table ingest can otherwise scan the
-- growing events table once per term until the next statistics refresh.
-- Scope the planner preference to this trigger, never analytics or searches.
BEGIN;
SET LOCAL lock_timeout='5s';
ALTER FUNCTION omnitrix.index_event_terms() SET enable_seqscan TO off;
COMMIT;
