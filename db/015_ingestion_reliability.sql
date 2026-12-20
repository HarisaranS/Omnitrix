BEGIN;

ALTER TABLE omnitrix.events ADD COLUMN was_replayed boolean NOT NULL DEFAULT false;

CREATE TABLE omnitrix.connector_history (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    source text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('poll','missing','recovered','monitoring_stopped')),
    state text CHECK (state IN ('healthy','retrying','error')),
    error_code text,
    attempt integer,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,id)
);
CREATE INDEX connector_history_source ON omnitrix.connector_history (tenant,source,recorded_at DESC,id DESC);
CREATE INDEX connector_history_expiry ON omnitrix.connector_history (tenant,recorded_at,id);

CREATE TABLE omnitrix.source_watch (
    tenant text NOT NULL,
    source text NOT NULL,
    monitoring_since timestamptz NOT NULL DEFAULT statement_timestamp(),
    missing_since timestamptz,
    PRIMARY KEY (tenant,source)
);

CREATE TABLE omnitrix.failed_records (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    source text NOT NULL,
    source_event_id text,
    reason text NOT NULL CHECK (reason IN ('invalid','conflict')),
    fingerprint bytea NOT NULL,
    payload bytea CHECK (octet_length(payload)<=32768),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    replayed_at timestamptz,
    replayed_event_id uuid,
    PRIMARY KEY (tenant,id),
    UNIQUE (tenant,source,fingerprint),
    CHECK ((replayed_at IS NULL)=(replayed_event_id IS NULL))
);
CREATE INDEX failed_records_queue ON omnitrix.failed_records (tenant,created_at DESC,id DESC);

DO $$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['connector_history','source_watch','failed_records'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',tbl);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',tbl);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=nullif(current_setting(''omnitrix.tenant'',true),''''))',tbl);
    END LOOP;
END $$;

GRANT SELECT,INSERT,DELETE ON omnitrix.connector_history,omnitrix.source_watch,omnitrix.failed_records TO omnitrix_app;
GRANT UPDATE (missing_since) ON omnitrix.source_watch TO omnitrix_app;
GRANT UPDATE (replayed_at,replayed_event_id,payload) ON omnitrix.failed_records TO omnitrix_app;
COMMIT;
