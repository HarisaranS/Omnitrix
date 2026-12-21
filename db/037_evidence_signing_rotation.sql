BEGIN;
-- Deployment registry containing public keys and operator activation history only.
CREATE TABLE omnitrix.evidence_signing_history (
    issuer text NOT NULL,
    key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    previous_key_id text,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer,key_id),
    FOREIGN KEY (issuer,previous_key_id) REFERENCES omnitrix.evidence_signing_history (issuer,key_id)
);
CREATE TABLE omnitrix.evidence_signing_active (
    issuer text PRIMARY KEY,
    key_id text NOT NULL,
    FOREIGN KEY (issuer,key_id) REFERENCES omnitrix.evidence_signing_history (issuer,key_id)
);
GRANT SELECT, INSERT ON omnitrix.evidence_signing_history TO omnitrix_app;
GRANT SELECT, INSERT, UPDATE (key_id) ON omnitrix.evidence_signing_active TO omnitrix_app;
COMMIT;
