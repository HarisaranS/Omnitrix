BEGIN;
ALTER TABLE omnitrix.case_activity DROP CONSTRAINT case_activity_kind_check;
ALTER TABLE omnitrix.case_activity ADD CHECK (kind IN ('note','disposition_note','alert_linked','event_linked','jira_comment_in','jira_comment_out'));
-- Migration 016's first table CHECK compares note presence with activity kind.
ALTER TABLE omnitrix.case_activity DROP CONSTRAINT case_activity_check;
ALTER TABLE omnitrix.case_activity ADD CHECK ((kind IN ('note','disposition_note','jira_comment_in','jira_comment_out')) = (note IS NOT NULL));

CREATE TABLE omnitrix.jira_sync (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    local_status text,
    remote_status text,
    comment_offset integer NOT NULL DEFAULT 0 CHECK (comment_offset >= 0),
    next_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    lease uuid,
    failures integer NOT NULL DEFAULT 0,
    error_code text,
    checked_at timestamptz,
    PRIMARY KEY (tenant,case_id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id),
    FOREIGN KEY (tenant,delivery_id) REFERENCES omnitrix.case_deliveries (tenant,id)
);
CREATE INDEX jira_sync_due ON omnitrix.jira_sync (tenant,next_at,case_id);

CREATE TABLE omnitrix.jira_comments_seen (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    remote_id text NOT NULL,
    PRIMARY KEY (tenant,case_id,remote_id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);

CREATE TABLE omnitrix.jira_comment_outbox (
    tenant text NOT NULL,
    activity_id uuid NOT NULL,
    case_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','working','retrying','delivered','failed')),
    attempt integer NOT NULL DEFAULT 0,
    next_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reconcile boolean NOT NULL DEFAULT false,
    remote_id text,
    error_code text,
    PRIMARY KEY (tenant,activity_id),
    FOREIGN KEY (tenant,activity_id) REFERENCES omnitrix.case_activity (tenant,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id),
    FOREIGN KEY (tenant,delivery_id) REFERENCES omnitrix.case_deliveries (tenant,id)
);
CREATE INDEX jira_comment_due ON omnitrix.jira_comment_outbox (tenant,case_id,next_at,activity_id)
    WHERE state IN ('pending','working','retrying');

DO $$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['jira_sync','jira_comments_seen','jira_comment_outbox'] LOOP
        EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',tbl);
        EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',tbl);
        EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant=nullif(current_setting(''omnitrix.tenant'',true),''''))',tbl);
    END LOOP;
END $$;
GRANT SELECT,INSERT ON omnitrix.jira_sync,omnitrix.jira_comments_seen,omnitrix.jira_comment_outbox TO omnitrix_app;
GRANT UPDATE (local_status,remote_status,comment_offset,next_at,lease,failures,error_code,checked_at) ON omnitrix.jira_sync TO omnitrix_app;
GRANT UPDATE (state,attempt,next_at,reconcile,remote_id,error_code) ON omnitrix.jira_comment_outbox TO omnitrix_app;
COMMIT;
