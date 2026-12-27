-- Ordered, tenant-scoped seeks for audit review and report evidence.
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_evidence_time
    ON omnitrix.audit (tenant,created_at DESC,evidence_id DESC);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid='omnitrix.audit_evidence_time'::regclass AND indisvalid
    ) THEN
        RAISE EXCEPTION 'Drop the invalid audit_evidence_time index concurrently and retry this migration';
    END IF;
END $$;
