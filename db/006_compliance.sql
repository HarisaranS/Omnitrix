BEGIN;
CREATE INDEX cases_evidence_time ON omnitrix.cases (tenant,updated_at DESC,id DESC);
ALTER TABLE omnitrix.audit ADD COLUMN evidence_id uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX audit_evidence_lookup ON omnitrix.audit (tenant,evidence_id);
GRANT SELECT (tenant,evidence_id,created_at,actor,action,resource) ON omnitrix.audit TO omnitrix_app;
COMMIT;
