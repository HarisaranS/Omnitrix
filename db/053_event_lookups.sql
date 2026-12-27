-- Apply with psql without a wrapping transaction. JSON extraction predicates
-- cannot reliably become index conditions below the tenant security barrier.
-- Project immutable lookup fields on insertion, without changing RLS.
BEGIN;
SET LOCAL lock_timeout='5s';
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN
        RAISE EXCEPTION 'Event lookup backfill requires a maintenance administrator';
    END IF;
END $$;
ALTER TABLE omnitrix.events
    ADD COLUMN IF NOT EXISTS entity_actor text,
    ADD COLUMN IF NOT EXISTS event_ms bigint,
    ADD COLUMN IF NOT EXISTS signin_outcome text;
CREATE OR REPLACE FUNCTION omnitrix.project_event_lookups() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.entity_actor := NEW.normalized->>'actor';
    NEW.event_ms := (NEW.normalized->>'time')::bigint;
    NEW.signin_outcome := CASE WHEN NEW.normalized->>'class_uid'='3002' AND NEW.normalized->>'activity_id'='1'
                               THEN NEW.normalized->>'status_id' END;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER project_event_lookups BEFORE INSERT OR UPDATE OF normalized
    ON omnitrix.events FOR EACH ROW EXECUTE FUNCTION omnitrix.project_event_lookups();
COMMIT;

-- Commit bounded batches and resume safely after interruption. Concurrent
-- inserts already have the projection. The application cannot update it.
DO $$
DECLARE
    previous_tenant text := '';
    previous_id uuid := '00000000-0000-0000-0000-000000000000';
    boundary record;
BEGIN
    LOOP
        SELECT tenant,id INTO boundary FROM (
            SELECT tenant,id FROM omnitrix.events
            WHERE (tenant,id)>(previous_tenant,previous_id) AND event_ms IS NULL AND normalized->>'time' IS NOT NULL
            ORDER BY tenant,id LIMIT 2000
        ) chunk ORDER BY tenant DESC,id DESC LIMIT 1;
        EXIT WHEN NOT FOUND;
        UPDATE omnitrix.events SET entity_actor=normalized->>'actor',
            event_ms=(normalized->>'time')::bigint,
            signin_outcome=CASE WHEN normalized->>'class_uid'='3002' AND normalized->>'activity_id'='1'
                                THEN normalized->>'status_id' END
            WHERE (tenant,id)>(previous_tenant,previous_id) AND (tenant,id)<=(boundary.tenant,boundary.id)
              AND event_ms IS NULL AND normalized->>'time' IS NOT NULL;
        previous_tenant:=boundary.tenant;
        previous_id:=boundary.id;
        COMMIT;
    END LOOP;
END $$;

CREATE INDEX CONCURRENTLY IF NOT EXISTS actor_observations ON omnitrix.events
    (tenant,source,entity_actor,event_ms DESC,id DESC) WHERE entity_actor IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS signin_observations ON omnitrix.events
    (tenant,source,entity_actor,signin_outcome,event_ms,id) WHERE signin_outcome IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS behavior_work ON omnitrix.events
    (tenant,event_ms,id)
    WHERE processed_at IS NOT NULL AND NOT behavior_checked
      AND (normalized ? 'endpoint' OR normalized->>'class_uid' IN ('3002','6003'))
      AND source <> 'onboarding-test';
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_index WHERE indexrelid IN ('omnitrix.actor_observations'::regclass,
        'omnitrix.signin_observations'::regclass,'omnitrix.behavior_work'::regclass) AND indisvalid) <> 3 THEN
        RAISE EXCEPTION 'Repair invalid event lookup indexes before starting workers';
    END IF;
END $$;
ANALYZE omnitrix.events;
