-- Expand the allowlist without rewriting scheduled reports or changing RLS.
BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE omnitrix.compliance_schedules
    DROP CONSTRAINT compliance_schedules_framework_check,
    ADD CONSTRAINT compliance_schedules_framework_check
        CHECK (framework IN ('soc2','iso27001','pcidss','hipaa','nistcsf'));
ALTER TABLE omnitrix.compliance_runs
    DROP CONSTRAINT compliance_runs_framework_check,
    ADD CONSTRAINT compliance_runs_framework_check
        CHECK (framework IN ('soc2','iso27001','pcidss','hipaa','nistcsf'));
COMMIT;
