BEGIN;
CREATE TABLE omnitrix.evidence_signing_revocations (
    issuer text NOT NULL,
    key_id text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer,key_id),
    FOREIGN KEY (issuer,key_id) REFERENCES omnitrix.evidence_signing_history (issuer,key_id)
);
GRANT SELECT, INSERT ON omnitrix.evidence_signing_revocations TO omnitrix_app;
COMMIT;
