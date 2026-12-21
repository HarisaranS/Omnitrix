BEGIN;
CREATE TABLE omnitrix.trust_signing_history (
    issuer text NOT NULL,
    key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    previous_key_id text,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer,key_id),
    UNIQUE NULLS NOT DISTINCT (issuer,previous_key_id),
    CHECK (previous_key_id IS DISTINCT FROM key_id),
    FOREIGN KEY (issuer,previous_key_id) REFERENCES omnitrix.trust_signing_history (issuer,key_id)
);
GRANT SELECT, INSERT ON omnitrix.trust_signing_history TO omnitrix_app;
COMMIT;
