BEGIN;
CREATE TABLE omnitrix.case_tasks (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    id uuid NOT NULL,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    owner text,
    completed boolean NOT NULL DEFAULT false,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,case_id,id),
    FOREIGN KEY (tenant,case_id) REFERENCES omnitrix.cases (tenant,id)
);

-- Persist a safe projection of each task change for the case timeline.
CREATE TABLE omnitrix.case_task_activity (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    task_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    actor text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('task_added','task_updated','task_completed','task_reopened')),
    title text NOT NULL,
    owner text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,case_id,id),
    FOREIGN KEY (tenant,case_id,task_id) REFERENCES omnitrix.case_tasks (tenant,case_id,id)
);
CREATE INDEX case_task_activity_time ON omnitrix.case_task_activity (tenant,case_id,created_at DESC,id DESC);

ALTER TABLE omnitrix.case_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.case_tasks USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));

ALTER TABLE omnitrix.case_task_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_task_activity FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.case_task_activity USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));

GRANT SELECT, INSERT ON omnitrix.case_tasks, omnitrix.case_task_activity TO omnitrix_app;
GRANT UPDATE (title,owner,completed,revision) ON omnitrix.case_tasks TO omnitrix_app;
COMMIT;
