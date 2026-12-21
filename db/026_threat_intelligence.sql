BEGIN;

CREATE TABLE omnitrix.threat_indicators (
    tenant text NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('ipv4','ipv6','domain','sha256')),
    value text COLLATE "C" NOT NULL CHECK (length(value) BETWEEN 1 AND 253),
    feed text COLLATE "C" NOT NULL CHECK (length(feed) BETWEEN 1 AND 128),
    confidence integer NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    active boolean NOT NULL,
    expires_at timestamptz NOT NULL,
    first_seen timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,kind,value,feed)
);
CREATE INDEX threat_indicators_recent ON omnitrix.threat_indicators
    (tenant,last_seen DESC,kind,value,feed);
CREATE INDEX threat_indicators_match ON omnitrix.threat_indicators
    (tenant,kind,value,confidence DESC,feed) WHERE active;

CREATE TABLE omnitrix.event_ioc_matches (
    tenant text NOT NULL,
    event_id uuid NOT NULL,
    kind text COLLATE "C" NOT NULL,
    value text COLLATE "C" NOT NULL,
    feed text COLLATE "C" NOT NULL,
    confidence integer NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    fields text[] NOT NULL,
    matched_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (tenant,event_id,kind,value,feed),
    FOREIGN KEY (tenant,event_id) REFERENCES omnitrix.events (tenant,id) ON DELETE CASCADE
);

ALTER TABLE omnitrix.threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.threat_indicators FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.threat_indicators USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));

ALTER TABLE omnitrix.event_ioc_matches ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.event_ioc_matches FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.event_ioc_matches USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));

GRANT SELECT, INSERT ON omnitrix.threat_indicators, omnitrix.event_ioc_matches TO omnitrix_app;
GRANT UPDATE (confidence,active,expires_at,last_seen) ON omnitrix.threat_indicators TO omnitrix_app;

COMMIT;
