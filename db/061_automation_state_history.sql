-- Keep state-filtered history and approval queues bounded as retained history grows.
SET lock_timeout = '5s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS response_workspace_state_history ON omnitrix.responses
    (tenant,state,created_at DESC,id DESC)
    WHERE parent_run IS NULL AND reason<>'';
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_index WHERE indexrelid=to_regclass('omnitrix.response_workspace_state_history') AND indisvalid) THEN
        RAISE EXCEPTION 'Rebuild the invalid response_workspace_state_history index concurrently';
    END IF;
END $$;
RESET lock_timeout;
