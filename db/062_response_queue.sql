BEGIN;

ALTER TABLE omnitrix.responses
    ADD COLUMN queued_at timestamptz,
    ADD COLUMN failure_code text NOT NULL DEFAULT '',
    DROP CONSTRAINT responses_state_check,
    ADD CHECK (state IN ('previewed','pending','queued','active','rejected','expired','rolled_back','failed')),
    ADD CHECK (state <> 'queued' OR (playbook='sequence' AND parent_run IS NULL
        AND queued_at IS NOT NULL AND reviewer IS NOT NULL)),
    ADD CHECK (failure_code IN ('','case_changed','access_changed','queue_timeout'));

DROP INDEX omnitrix.case_sequence_inflight;
CREATE UNIQUE INDEX case_sequence_inflight ON omnitrix.responses (tenant,case_id,authored_playbook_id)
    WHERE state IN ('pending','queued','active') AND playbook='sequence';
CREATE INDEX response_execution_queue ON omnitrix.responses (tenant,queued_at,id) WHERE state='queued';
GRANT UPDATE (queued_at,failure_code) ON omnitrix.responses TO omnitrix_app;

COMMIT;
