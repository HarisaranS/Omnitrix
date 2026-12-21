BEGIN;

ALTER TABLE omnitrix.alias_suggestion_decisions
    ADD COLUMN rejection_id uuid,
    ADD FOREIGN KEY (tenant,rejection_id) REFERENCES omnitrix.alias_suggestion_decisions (tenant,id),
    DROP CONSTRAINT alias_suggestion_decisions_decision_check,
    ADD CHECK (decision IN ('approved','rejected','reopened')),
    ADD CHECK ((decision='reopened') = (rejection_id IS NOT NULL)),
    DROP CONSTRAINT alias_suggestion_decisions_check,
    ADD CHECK (
        (decision IN ('rejected','reopened') AND reason IS NOT NULL AND length(reason) BETWEEN 1 AND 500 AND entity_id IS NULL)
        OR (decision='approved' AND reason IS NULL AND entity_id IS NOT NULL)
    );

DROP INDEX omnitrix.alias_suggestion_rejected_pair;
CREATE INDEX alias_suggestion_rejected_pair ON omnitrix.alias_suggestion_decisions (tenant,pair)
    WHERE decision='rejected';
CREATE UNIQUE INDEX alias_suggestion_reopened_rejection ON omnitrix.alias_suggestion_decisions (tenant,rejection_id)
    WHERE decision='reopened';

COMMIT;
