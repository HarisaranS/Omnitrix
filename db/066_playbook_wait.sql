BEGIN;
ALTER TABLE omnitrix.authored_playbooks
    ADD COLUMN wait_seconds int NOT NULL DEFAULT 0
    CHECK (wait_seconds BETWEEN 0 AND 3600 AND (wait_seconds=0 OR action='sequence'));
ALTER TABLE omnitrix.responses
    ADD COLUMN wait_seconds int NOT NULL DEFAULT 0
        CHECK (wait_seconds BETWEEN 0 AND 3600 AND (wait_seconds=0 OR (playbook='sequence' AND parent_run IS NULL))),
    ADD COLUMN resume_at timestamptz,
    DROP CONSTRAINT responses_state_check,
    ADD CHECK (state IN ('previewed','pending','queued','waiting','active','rejected','expired','rolled_back','failed','cancelled')),
    ADD CHECK (state NOT IN ('waiting','cancelled') OR (wait_seconds>0 AND resume_at IS NOT NULL
        AND queued_at IS NOT NULL AND reviewer IS NOT NULL));
DROP INDEX omnitrix.case_sequence_inflight;
CREATE UNIQUE INDEX case_sequence_inflight ON omnitrix.responses (tenant,case_id,authored_playbook_id)
    WHERE state IN ('pending','queued','waiting','active') AND playbook='sequence';
DROP INDEX omnitrix.response_execution_queue;
CREATE INDEX response_execution_queue ON omnitrix.responses (tenant,coalesce(resume_at,queued_at),id)
    WHERE state IN ('queued','waiting');
GRANT UPDATE (resume_at) ON omnitrix.responses TO omnitrix_app;
COMMIT;
