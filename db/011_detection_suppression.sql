CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS alerts_detection_suppression
    ON omnitrix.alerts (tenant,rule_id,rule_version,suppression_source,suppression_actor,suppression_bucket)
    WHERE suppression_bucket IS NOT NULL;


DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid='omnitrix.alerts_detection_suppression'::regclass AND indisvalid
    ) THEN
        RAISE EXCEPTION 'Drop the invalid alerts_detection_suppression index concurrently and retry this migration';
    END IF;
END $$;
