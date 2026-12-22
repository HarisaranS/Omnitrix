BEGIN;
CREATE TABLE omnitrix.response_triggers (
    tenant text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    playbook_id uuid NOT NULL,
    requester text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (tenant,severity),
    FOREIGN KEY (tenant,playbook_id) REFERENCES omnitrix.authored_playbooks(tenant,id)
);
ALTER TABLE omnitrix.response_triggers ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.response_triggers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.response_triggers
    USING (tenant = nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT,INSERT,DELETE ON omnitrix.response_triggers TO omnitrix_app;
CREATE INDEX response_workspace_history ON omnitrix.responses (tenant,created_at DESC,id DESC)
    WHERE parent_run IS NULL AND reason<>'';
COMMIT;
