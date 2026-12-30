BEGIN;
ALTER TABLE omnitrix.authored_playbooks
    DROP CONSTRAINT authored_playbooks_switch_limit,
    DROP CONSTRAINT authored_playbooks_action_steps,
    ADD CONSTRAINT authored_playbooks_inline_limit
        CHECK (jsonb_typeof(steps)='array' AND jsonb_array_length(steps)<=15),
    ADD CONSTRAINT authored_playbooks_action_steps
        CHECK ((action IN ('hold_disposition','priority_review','handoff_review') AND steps='[]')
            OR (action='sequence' AND jsonb_array_length(steps) BETWEEN 1 AND 15));
ALTER TABLE omnitrix.responses
    DROP CONSTRAINT responses_step_preview_check,
    DROP CONSTRAINT responses_check6,
    ADD CHECK (jsonb_typeof(step_preview)='array' AND jsonb_array_length(step_preview)<=15),
    ADD CONSTRAINT response_wait_schedule
        CHECK (state NOT IN ('waiting','cancelled') OR (playbook='sequence' AND parent_run IS NULL
            AND resume_at IS NOT NULL AND queued_at IS NOT NULL AND reviewer IS NOT NULL));
COMMIT;
