BEGIN;
ALTER TABLE omnitrix.authored_playbooks
    DROP CONSTRAINT authored_playbooks_step_limit,
    DROP CONSTRAINT authored_playbooks_action_steps,
    ADD CONSTRAINT authored_playbooks_merge_limit
        CHECK (jsonb_typeof(steps)='array' AND jsonb_array_length(steps)<=5),
    ADD CONSTRAINT authored_playbooks_action_steps
        CHECK ((action IN ('hold_disposition','priority_review','handoff_review') AND steps='[]')
            OR (action='sequence' AND jsonb_array_length(steps) BETWEEN 1 AND 5));
ALTER TABLE omnitrix.responses
    DROP CONSTRAINT responses_step_preview_check,
    DROP CONSTRAINT responses_playbook_check,
    ADD CHECK (jsonb_typeof(step_preview)='array' AND jsonb_array_length(step_preview)<=5),
    ADD CHECK (playbook IN ('hold_disposition','priority_review','handoff_review','sequence'));
COMMIT;
