BEGIN;

CREATE TABLE omnitrix.event_archive (
    tenant text NOT NULL,
    id uuid NOT NULL,
    source text NOT NULL,
    source_event_id text NOT NULL,
    received_at timestamptz NOT NULL,
    archived_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    storage_bytes integer NOT NULL CHECK (storage_bytes BETWEEN 1 AND 4194304),
    PRIMARY KEY (tenant,id)
);
CREATE INDEX event_archive_page ON omnitrix.event_archive (tenant,received_at DESC,id DESC);

ALTER TABLE omnitrix.event_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.event_archive FORCE ROW LEVEL SECURITY;
CREATE POLICY event_archive_tenant ON omnitrix.event_archive
    USING (tenant = nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT,INSERT ON omnitrix.event_archive TO omnitrix_app;

-- The worker inserts the manifest only after durable storage. Recording the
-- manifest and removing the hot row happen in the same database transaction.
ALTER POLICY event_retention ON omnitrix.events USING (
    processed_at IS NOT NULL
    AND received_at < (
        SELECT statement_timestamp() - policy.retention_days * interval '24 hours'
        FROM omnitrix.tenant_data_policy policy
        WHERE policy.tenant = events.tenant AND policy.retention_days > 0
    )
    AND EXISTS (SELECT FROM omnitrix.event_archive a WHERE (a.tenant,a.id)=(events.tenant,events.id))
);

COMMIT;
