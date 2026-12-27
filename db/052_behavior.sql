BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE omnitrix.events ADD COLUMN behavior_checked boolean NOT NULL DEFAULT false;
GRANT UPDATE (behavior_checked) ON omnitrix.events TO omnitrix_app;

CREATE TABLE omnitrix.behavior_windows (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('user','device')),
    source text NOT NULL,
    provider text NOT NULL,
    entity text NOT NULL,
    hour_start timestamptz NOT NULL,
    score smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
    assessment jsonb NOT NULL,
    anchor uuid NOT NULL,
    alert_id uuid,
    PRIMARY KEY (tenant,id),
    UNIQUE (tenant,kind,source,provider,entity,hour_start),
    FOREIGN KEY (tenant,anchor) REFERENCES omnitrix.events(tenant,id) ON DELETE CASCADE,
    FOREIGN KEY (tenant,alert_id) REFERENCES omnitrix.alerts(tenant,id)
);
CREATE INDEX behavior_anchor ON omnitrix.behavior_windows (tenant,anchor);
CREATE INDEX behavior_risk ON omnitrix.behavior_windows (tenant,score DESC,hour_start DESC,id DESC);
CREATE INDEX behavior_alert ON omnitrix.behavior_windows (tenant,alert_id) WHERE alert_id IS NOT NULL;
CREATE INDEX behavior_time ON omnitrix.behavior_windows (tenant,hour_start DESC);
ALTER TABLE omnitrix.behavior_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.behavior_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.behavior_windows
    USING (tenant=current_setting('omnitrix.tenant',true))
    WITH CHECK (tenant=current_setting('omnitrix.tenant',true));
GRANT SELECT,INSERT ON omnitrix.behavior_windows TO omnitrix_app;
GRANT UPDATE (score,assessment,anchor,alert_id) ON omnitrix.behavior_windows TO omnitrix_app;
COMMIT;

CREATE INDEX CONCURRENTLY IF NOT EXISTS behavior_pending ON omnitrix.events
    (tenant,((normalized->>'time')::bigint) DESC,id)
    WHERE processed_at IS NOT NULL AND NOT behavior_checked
      AND (normalized ? 'endpoint' OR normalized->>'class_uid' IN ('3002','6003'))
      AND source <> 'onboarding-test';
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_index WHERE indexrelid='omnitrix.behavior_pending'::regclass AND indisvalid) THEN
        RAISE EXCEPTION 'Rebuild the invalid behavior_pending index concurrently before starting workers';
    END IF;
END $$;
