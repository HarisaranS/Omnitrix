BEGIN;
ALTER TABLE omnitrix.responses
    DROP CONSTRAINT responses_step_preview_check,
    ADD CONSTRAINT responses_expanded_step_limit
        CHECK (jsonb_typeof(step_preview)='array' AND jsonb_array_length(step_preview)<=32);
COMMIT;
