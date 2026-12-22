BEGIN;

CREATE TABLE omnitrix.compliance_schedules (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    framework text NOT NULL CHECK (framework IN ('soc2','iso27001')),
    cadence text NOT NULL CHECK (cadence IN ('daily','weekly')),
    window_days integer NOT NULL CHECK (window_days BETWEEN 1 AND 90),
    enabled boolean NOT NULL,
    next_run timestamptz NOT NULL,
    revision integer NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant,id)
);
CREATE UNIQUE INDEX compliance_schedule_name ON omnitrix.compliance_schedules (tenant,lower(name));
CREATE INDEX compliance_schedule_due ON omnitrix.compliance_schedules (tenant,next_run,id) WHERE enabled;

CREATE TABLE omnitrix.compliance_runs (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    schedule_id uuid NOT NULL,
    scheduled_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    framework text NOT NULL CHECK (framework IN ('soc2','iso27001')),
    window_days integer NOT NULL CHECK (window_days BETWEEN 1 AND 90),
    report jsonb,
    PRIMARY KEY (tenant,id),
    UNIQUE (tenant,schedule_id,scheduled_at),
    FOREIGN KEY (tenant,schedule_id) REFERENCES omnitrix.compliance_schedules (tenant,id)
);

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['compliance_schedules','compliance_runs'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',name);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',name);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=current_setting(''omnitrix.tenant'',true)) WITH CHECK (tenant=current_setting(''omnitrix.tenant'',true))',name);
        EXECUTE format('GRANT SELECT, INSERT ON omnitrix.%I TO omnitrix_app',name);
    END LOOP;
END $$;
GRANT UPDATE (name,framework,cadence,window_days,enabled,next_run,revision)
    ON omnitrix.compliance_schedules TO omnitrix_app;

COMMIT;
