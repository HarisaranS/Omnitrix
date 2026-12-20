BEGIN;
CREATE TABLE omnitrix.copilot_summaries (
    tenant text NOT NULL,
    id uuid NOT NULL,
    case_id uuid NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    observation jsonb NOT NULL,
    PRIMARY KEY (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);
CREATE INDEX copilot_case_history ON omnitrix.copilot_summaries (tenant,case_id,created_at DESC,id DESC);

CREATE TABLE omnitrix.copilot_feedback (
    tenant text NOT NULL,
    summary_id uuid NOT NULL,
    actor text NOT NULL,
    rating text NOT NULL CHECK (rating IN ('helpful','needs_review')),
    comment text NOT NULL CHECK (length(comment) <= 500),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant,summary_id,actor),
    FOREIGN KEY (tenant,summary_id) REFERENCES omnitrix.copilot_summaries (tenant,id)
);

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['copilot_summaries','copilot_feedback'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',name);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',name);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=nullif(current_setting(''omnitrix.tenant'',true),'''')) WITH CHECK (tenant=nullif(current_setting(''omnitrix.tenant'',true),''''))',name);
        EXECUTE format('GRANT SELECT,INSERT ON omnitrix.%I TO omnitrix_app',name);
    END LOOP;
END $$;
COMMIT;
