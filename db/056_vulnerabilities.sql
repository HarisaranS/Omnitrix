BEGIN;
SET LOCAL lock_timeout='5s';
CREATE TABLE omnitrix.findings (
 tenant text NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), asset_id uuid NOT NULL,
 reference text NOT NULL CHECK(length(reference) BETWEEN 1 AND 100),
 component text NOT NULL CHECK(length(component) BETWEEN 1 AND 160),
 title text NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
 cvss numeric(3,1) NOT NULL CHECK(cvss BETWEEN 0 AND 10), exploited boolean NOT NULL,
 owner_name text NOT NULL CHECK(length(owner_name) BETWEEN 1 AND 160), due date NOT NULL,
 state text NOT NULL DEFAULT 'open' CHECK(state IN ('open','working','review','verified')),
 revision integer NOT NULL DEFAULT 1, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,asset_id) REFERENCES omnitrix.assets(tenant,id)
);
CREATE UNIQUE INDEX finding_identity ON omnitrix.findings(tenant,asset_id,lower(reference),lower(component));
CREATE INDEX finding_queue ON omnitrix.findings(tenant,state,due);
CREATE TABLE omnitrix.finding_history (
 tenant text NOT NULL, finding_id uuid NOT NULL, revision integer NOT NULL,
 actor text NOT NULL, state text NOT NULL, owner_name text NOT NULL, due date NOT NULL,
 note text NOT NULL CHECK(length(note) BETWEEN 1 AND 2000), created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant,finding_id,revision), FOREIGN KEY(tenant,finding_id) REFERENCES omnitrix.findings(tenant,id)
);
ALTER TABLE omnitrix.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.findings FORCE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.finding_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE omnitrix.finding_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON omnitrix.findings USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));
CREATE POLICY tenant_scope ON omnitrix.finding_history USING (tenant=nullif(current_setting('omnitrix.tenant',true),''));
GRANT SELECT, INSERT ON omnitrix.findings,omnitrix.finding_history TO omnitrix_app;
GRANT UPDATE(owner_name,due,state,revision,updated_at) ON omnitrix.findings TO omnitrix_app;
COMMIT;
