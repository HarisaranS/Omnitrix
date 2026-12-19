BEGIN;

CREATE SCHEMA omnitrix;
REVOKE ALL ON SCHEMA omnitrix FROM PUBLIC;
GRANT USAGE ON SCHEMA omnitrix TO omnitrix_app;

CREATE TABLE omnitrix.events (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    source text NOT NULL,
    source_event_id text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    normalized jsonb NOT NULL,
    raw bytea,
    processed_at timestamptz,
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, source, source_event_id)
);
CREATE INDEX pending_events ON omnitrix.events (tenant, received_at, id) WHERE processed_at IS NULL;

CREATE TABLE omnitrix.alerts (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    event_id uuid NOT NULL,
    rule_id uuid NOT NULL,
    rule_version integer NOT NULL CHECK (rule_version > 0),
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, event_id) REFERENCES omnitrix.events (tenant, id),
    UNIQUE (tenant, event_id, rule_id, rule_version)
);
CREATE INDEX alert_queue ON omnitrix.alerts (tenant, created_at DESC, id DESC);

CREATE TABLE omnitrix.cases (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    alert_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'open',
    note text NOT NULL DEFAULT '',
    revision integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, alert_id) REFERENCES omnitrix.alerts (tenant, id),
    UNIQUE (tenant, alert_id),
    CHECK (status IN ('open', 'investigating', 'confirmed', 'benign')),
    CHECK (length(note) <= 4000)
);
CREATE INDEX case_queue ON omnitrix.cases (tenant, created_at DESC, id DESC);

CREATE TABLE omnitrix.audit (
    tenant text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    action text NOT NULL,
    resource text,
    details jsonb NOT NULL
);
CREATE INDEX audit_tenant_time ON omnitrix.audit (tenant, created_at DESC, id DESC);

DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['events', 'alerts', 'cases', 'audit'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant = nullif(current_setting(''omnitrix.tenant'', true), '''')) WITH CHECK (tenant = nullif(current_setting(''omnitrix.tenant'', true), ''''))',
            table_name
        );
    END LOOP;
END $$;

GRANT SELECT, INSERT ON omnitrix.events, omnitrix.alerts, omnitrix.cases TO omnitrix_app;
GRANT UPDATE (processed_at) ON omnitrix.events TO omnitrix_app;
GRANT UPDATE (status, note, revision, updated_at) ON omnitrix.cases TO omnitrix_app;
GRANT INSERT ON omnitrix.audit TO omnitrix_app;

COMMIT;
