BEGIN;

ALTER TABLE omnitrix.cases
    ADD COLUMN assigned_to text,
    ADD COLUMN sla_deadline timestamptz,
    ADD COLUMN sla_escalated_at timestamptz,
    ADD COLUMN resolved_at timestamptz;
CREATE INDEX cases_sla_unset ON omnitrix.cases (tenant, created_at, id)
    WHERE sla_deadline IS NULL AND status IN ('open','investigating');
CREATE INDEX cases_sla_due ON omnitrix.cases (tenant, sla_deadline, id)
    WHERE sla_deadline IS NOT NULL AND sla_escalated_at IS NULL AND status IN ('open','investigating');
GRANT UPDATE (assigned_to, sla_deadline, sla_escalated_at, resolved_at) ON omnitrix.cases TO omnitrix_app;

CREATE TABLE omnitrix.case_assignments (
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    revision integer NOT NULL,
    actor text NOT NULL,
    previous_owner text,
    new_owner text,
    note text NOT NULL CHECK (char_length(note) <= 1000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant, case_id, revision),
    FOREIGN KEY (tenant, case_id) REFERENCES omnitrix.cases (tenant, id)
);
ALTER TABLE omnitrix.case_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY case_assignment_tenant ON omnitrix.case_assignments
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
GRANT SELECT, INSERT ON omnitrix.case_assignments TO omnitrix_app;

CREATE TABLE omnitrix.case_notifications (
    tenant text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    recipient text NOT NULL,
    case_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('assigned', 'handoff', 'sla_breached')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    read_at timestamptz,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, case_id) REFERENCES omnitrix.cases (tenant, id)
);
CREATE INDEX case_inbox ON omnitrix.case_notifications (tenant, recipient, created_at DESC, id DESC);
CREATE INDEX case_inbox_unread ON omnitrix.case_notifications (tenant, recipient) WHERE read_at IS NULL;
ALTER TABLE omnitrix.case_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.case_notifications FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_insert ON omnitrix.case_notifications FOR INSERT
    WITH CHECK (tenant = nullif(current_setting('omnitrix.tenant', true), ''));
CREATE POLICY notification_recipient ON omnitrix.case_notifications FOR SELECT
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), '') AND
        recipient = nullif(current_setting('omnitrix.notification_subject', true), ''));
CREATE POLICY notification_mark_read ON omnitrix.case_notifications FOR UPDATE
    USING (tenant = nullif(current_setting('omnitrix.tenant', true), '') AND
        recipient = nullif(current_setting('omnitrix.notification_subject', true), ''));
GRANT SELECT, INSERT ON omnitrix.case_notifications TO omnitrix_app;
GRANT UPDATE (read_at) ON omnitrix.case_notifications TO omnitrix_app;

COMMIT;
