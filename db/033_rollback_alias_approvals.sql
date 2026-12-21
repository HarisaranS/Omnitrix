BEGIN;

ALTER TABLE omnitrix.alias_suggestion_decisions
    ADD COLUMN approval_id uuid,
    ADD COLUMN applied_revision uuid,
    ADD COLUMN added_aliases jsonb,
    ADD FOREIGN KEY (tenant,approval_id) REFERENCES omnitrix.alias_suggestion_decisions (tenant,id),
    DROP CONSTRAINT alias_suggestion_decisions_decision_check,
    DROP CONSTRAINT alias_suggestion_decisions_check1,
    ADD CHECK (decision IN ('approved','rejected','reopened','rolled_back')),
    ADD CHECK ((decision='rolled_back') = (approval_id IS NOT NULL)),
    ADD CHECK (
        (decision IN ('rejected','reopened') AND reason IS NOT NULL AND length(reason) BETWEEN 1 AND 500 AND entity_id IS NULL)
        OR (decision='approved' AND reason IS NULL AND entity_id IS NOT NULL)
        OR (decision='rolled_back' AND reason IS NOT NULL AND length(reason) BETWEEN 1 AND 500 AND entity_id IS NOT NULL)
    ),
    ADD CHECK ((applied_revision IS NULL AND added_aliases IS NULL)
        OR (decision='approved' AND applied_revision IS NOT NULL AND added_aliases IS NOT NULL
            AND jsonb_typeof(added_aliases)='array' AND jsonb_array_length(added_aliases) BETWEEN 1 AND 2
            AND pair @> added_aliases));

-- A legacy approval at the current revision with exactly the two observed aliases
-- must have created the entity: extending an existing entity adds a third alias.
UPDATE omnitrix.alias_suggestion_decisions d
SET applied_revision=e.revision,added_aliases=d.pair
FROM omnitrix.workspace_entities e
WHERE d.decision='approved' AND d.tenant=e.tenant AND d.entity_id=e.id
    AND jsonb_array_length(e.aliases)=2 AND e.aliases @> d.pair
    AND EXISTS (
        SELECT FROM omnitrix.audit a
        WHERE a.tenant=d.tenant AND a.resource=d.entity_id AND a.action='entity.alias_suggestion_approved'
            AND a.details->>'decision_id'=d.id::text AND a.details->>'revision'=e.revision::text
    );

CREATE UNIQUE INDEX alias_suggestion_rolled_back_approval ON omnitrix.alias_suggestion_decisions (tenant,approval_id)
    WHERE decision='rolled_back';

COMMIT;
