BEGIN;

CREATE TABLE omnitrix.authored_playbooks (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 100),
    action text NOT NULL CHECK (action IN ('hold_disposition','priority_review')),
    duration_minutes integer NOT NULL CHECK (duration_minutes BETWEEN 1 AND 60),
    PRIMARY KEY (tenant,id)
);
CREATE UNIQUE INDEX authored_playbook_title ON omnitrix.authored_playbooks (tenant, lower(title));
ALTER TABLE omnitrix.authored_playbooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.authored_playbooks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.authored_playbooks
    USING (tenant = current_setting('omnitrix.tenant', true))
    WITH CHECK (tenant = current_setting('omnitrix.tenant', true));
GRANT SELECT, INSERT ON omnitrix.authored_playbooks TO omnitrix_app;

ALTER TABLE omnitrix.responses
    ADD COLUMN authored_playbook_id uuid,
    ADD COLUMN authored_title text NOT NULL DEFAULT '',
    ADD FOREIGN KEY (tenant,authored_playbook_id) REFERENCES omnitrix.authored_playbooks (tenant,id);
COMMIT;
