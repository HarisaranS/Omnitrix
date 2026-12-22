BEGIN;

ALTER TABLE omnitrix.authored_playbooks
    ADD COLUMN steps jsonb NOT NULL DEFAULT '[]',
    ADD CHECK (jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) <= 2),
    DROP CONSTRAINT authored_playbooks_action_check,
    ADD CHECK ((action IN ('hold_disposition','priority_review') AND steps='[]')
        OR (action='sequence' AND jsonb_array_length(steps) BETWEEN 1 AND 2));

ALTER TABLE omnitrix.responses
    ADD COLUMN step_preview jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN parent_run uuid,
    ADD FOREIGN KEY (tenant,parent_run) REFERENCES omnitrix.responses (tenant,id),
    DROP CONSTRAINT responses_playbook_check,
    ADD CHECK (playbook IN ('hold_disposition','priority_review','sequence')),
    DROP CONSTRAINT responses_state_check,
    ADD CHECK (state IN ('previewed','pending','active','rejected','expired','rolled_back','failed')),
    ADD CHECK (jsonb_typeof(step_preview)='array' AND jsonb_array_length(step_preview)<=2),
    ADD CHECK (parent_run IS NULL OR playbook<>'sequence');

DROP INDEX omnitrix.case_response_inflight;
CREATE UNIQUE INDEX case_response_inflight ON omnitrix.responses (tenant,case_id,playbook)
    WHERE state IN ('pending','active') AND playbook<>'sequence';
CREATE UNIQUE INDEX case_sequence_inflight ON omnitrix.responses (tenant,case_id,authored_playbook_id)
    WHERE state IN ('pending','active') AND playbook='sequence';

GRANT UPDATE (step_preview) ON omnitrix.responses TO omnitrix_app;
CREATE INDEX response_child_runs ON omnitrix.responses (tenant,parent_run) WHERE parent_run IS NOT NULL;
COMMIT;
