BEGIN;

CREATE TABLE omnitrix.case_activity (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    case_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('note','disposition_note','alert_linked','event_linked')),
    actor text,
    note text CHECK (char_length(note) <= 4000),
    alert_id uuid,
    event_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id),
    FOREIGN KEY (tenant,alert_id) REFERENCES omnitrix.alerts (tenant,id),
    FOREIGN KEY (tenant,event_id) REFERENCES omnitrix.events (tenant,id),
    CHECK ((kind IN ('note','disposition_note')) = (note IS NOT NULL)),
    CHECK ((kind = 'alert_linked') = (alert_id IS NOT NULL)),
    CHECK ((kind = 'event_linked') = (event_id IS NOT NULL))
);
CREATE INDEX case_activity_history ON omnitrix.case_activity (tenant,case_id,created_at DESC,id DESC);
CREATE UNIQUE INDEX case_activity_alert ON omnitrix.case_activity (tenant,case_id,alert_id) WHERE alert_id IS NOT NULL;
CREATE UNIQUE INDEX case_activity_event ON omnitrix.case_activity (tenant,case_id,event_id) WHERE event_id IS NOT NULL;
ALTER TABLE omnitrix.case_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_activity FORCE ROW LEVEL SECURITY;
CREATE POLICY case_activity_tenant ON omnitrix.case_activity
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT,INSERT ON omnitrix.case_activity TO omnitrix_app;

COMMIT;
