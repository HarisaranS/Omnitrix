-- Run as a maintenance administrator with permission to backfill every tenant.
-- Indexes on the existing events table are created outside a transaction.
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_received
    ON omnitrix.events (tenant, received_at DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_source_received
    ON omnitrix.events (tenant, source, received_at DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS events_actor_time
    ON omnitrix.events (tenant, (normalized->>'actor'), ((normalized->>'time')::bigint), id)
    WHERE normalized->>'actor' IS NOT NULL;

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_roles r WHERE r.rolname = current_user AND (r.rolbypassrls OR r.rolsuper)
    ) THEN
        RAISE EXCEPTION 'Event search backfill requires a maintenance administrator with BYPASSRLS';
    END IF;
    IF (
        SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
        WHERE i.indrelid = 'omnitrix.events'::regclass AND i.indisvalid AND
            c.relname IN ('events_received', 'events_source_received', 'events_actor_time')
    ) <> 3 THEN
        RAISE EXCEPTION 'Repair invalid event indexes before installing keyword search';
    END IF;
END $$;

CREATE TABLE omnitrix.event_terms (
    tenant text NOT NULL,
    term text COLLATE "C" NOT NULL,
    received_at timestamptz NOT NULL,
    event_id uuid NOT NULL,
    PRIMARY KEY (tenant, term, received_at, event_id),
    FOREIGN KEY (tenant, event_id) REFERENCES omnitrix.events (tenant, id) ON DELETE CASCADE
);
CREATE INDEX event_terms_parent ON omnitrix.event_terms (tenant, event_id);
ALTER TABLE omnitrix.event_terms ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.event_terms FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.event_terms
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''))
    WITH CHECK (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT ON omnitrix.event_terms TO omnitrix_app;

CREATE FUNCTION omnitrix.event_lexemes(document jsonb) RETURNS SETOF text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
    SELECT unnest((tsvector_to_array(to_tsvector('simple',
        coalesce(document->>'actor','') || ' ' || coalesce(document->>'message',''))))[1:128])
$$;

CREATE FUNCTION omnitrix.index_event_terms() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO omnitrix.event_terms (tenant, term, received_at, event_id)
    SELECT e.tenant, term, e.received_at, e.id
    FROM inserted_events e CROSS JOIN LATERAL omnitrix.event_lexemes(e.normalized) AS term;
    RETURN NULL;
END $$;

-- The write lock taken by CREATE TRIGGER closes the gap between backfill and new inserts.
CREATE TRIGGER index_event_terms AFTER INSERT ON omnitrix.events
    REFERENCING NEW TABLE AS inserted_events
    FOR EACH STATEMENT EXECUTE FUNCTION omnitrix.index_event_terms();

INSERT INTO omnitrix.event_terms (tenant, term, received_at, event_id)
SELECT e.tenant, term, e.received_at, e.id
FROM omnitrix.events e CROSS JOIN LATERAL omnitrix.event_lexemes(e.normalized) AS term;

COMMIT;
