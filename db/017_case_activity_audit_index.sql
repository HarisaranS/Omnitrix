CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_resource_time
    ON omnitrix.audit (tenant,resource,created_at DESC,evidence_id DESC)
    WHERE resource IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid='omnitrix.audit_resource_time'::regclass AND indisvalid
    ) THEN
        RAISE EXCEPTION 'Drop the invalid audit_resource_time index concurrently and retry this migration';
    END IF;
END $$;
