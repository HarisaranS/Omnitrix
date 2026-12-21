BEGIN;

ALTER TABLE omnitrix.alerts ADD COLUMN triage_case_id uuid;
ALTER TABLE omnitrix.alerts ADD CONSTRAINT alerts_triage_case_fkey
    FOREIGN KEY (tenant, triage_case_id) REFERENCES omnitrix.cases (tenant, id);
CREATE INDEX alerts_triage_case ON omnitrix.alerts (tenant, triage_case_id) WHERE triage_case_id IS NOT NULL;
GRANT UPDATE (triage_case_id) ON omnitrix.alerts TO omnitrix_app;

COMMIT;
