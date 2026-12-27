-- Serve the exact indicator's latest evidence without sorting unrelated matches.
SET lock_timeout = '5s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS event_ioc_indicator_recent ON omnitrix.event_ioc_matches
    (tenant,kind,value,feed,matched_at DESC,event_id DESC);
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_index WHERE indexrelid=to_regclass('omnitrix.event_ioc_indicator_recent') AND indisvalid) THEN
        RAISE EXCEPTION 'Rebuild the invalid event_ioc_indicator_recent index concurrently before enabling indicator investigations';
    END IF;
END $$;
RESET lock_timeout;
