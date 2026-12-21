package main

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const aliasImpactLimit = 2000

type aliasRuleImpact struct {
	ID      string        `json:"id"`
	Version int           `json:"version"`
	Title   string        `json:"title"`
	State   string        `json:"state"`
	Gained  int           `json:"gained"`
	Lost    int           `json:"lost"`
	Gains   []dryRunEvent `json:"gain_examples"`
	Losses  []dryRunEvent `json:"loss_examples"`
}

type aliasImpact struct {
	From      time.Time         `json:"from"`
	To        time.Time         `json:"to"`
	Scanned   int               `json:"scanned"`
	Truncated bool              `json:"truncated"`
	Evaluated int               `json:"evaluated"`
	Rules     []aliasRuleImpact `json:"rules"`
}

func (s server) previewAliasApproval(w http.ResponseWriter, r *http.Request, p session) {
	var input aliasApprovalInput
	if !readJSON(w, r, 4096, &input) {
		return
	}
	if !input.valid() {
		problem(w, http.StatusBadRequest, "Choose a valid entity and two matching observations from different collectors.")
		return
	}
	s.previewAliasChange(w, r, p, func(ctx context.Context, tx pgx.Tx, items []workspaceEntity) (workspaceEntity, error) {
		pair := canonicalAliasPair(input.Evidence[0].Alias, input.Evidence[1].Alias)
		if rejected, err := aliasRejected(ctx, tx, p.Tenant, pair); err != nil {
			return workspaceEntity{}, err
		} else if rejected {
			return workspaceEntity{}, errAliasRejected
		}
		if _, err := verifyAliasEvidence(ctx, tx, p.Tenant, input.Evidence, false); err != nil {
			return workspaceEntity{}, err
		}
		entity, _, err := input.proposedEntity(s.config.entities[p.Tenant], items)
		return entity, err
	})
}

func (s server) previewAliasRollback(w http.ResponseWriter, r *http.Request, p session) {
	s.previewAliasChange(w, r, p, func(ctx context.Context, tx pgx.Tx, _ []workspaceEntity) (workspaceEntity, error) {
		entity, _, err := proposedAliasRollback(ctx, tx, p.Tenant, r.PathValue("id"))
		return entity, err
	})
}

func (s server) previewAliasChange(w http.ResponseWriter, r *http.Request, p session,
	propose func(context.Context, pgx.Tx, []workspaceEntity) (workspaceEntity, error)) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	result := aliasImpact{Rules: []aliasRuleImpact{}}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		entity, err := propose(ctx, tx, items)
		if err != nil {
			return err
		}
		configured := s.config.entities[p.Tenant]
		if _, err = validateWorkspaceEntity(configured, items, entity, len(entity.Aliases) == 0); err != nil {
			return err
		}
		before := mergeEntityIndex(p.Tenant, configured, items)
		afterItems := slices.DeleteFunc(slices.Clone(items), func(item workspaceEntity) bool { return item.ID == entity.ID })
		if len(entity.Aliases) != 0 {
			afterItems = append(afterItems, entity)
		}
		after := mergeEntityIndex(p.Tenant, configured, afterItems)
		return evaluateAliasImpact(ctx, tx, p.Tenant, &result, before, after)
	})
	if err != nil {
		aliasDecisionError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func evaluateAliasImpact(ctx context.Context, tx pgx.Tx, tenant string, result *aliasImpact, before, after entityIndex) error {
	if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&result.To); err != nil {
		return err
	}
	result.From = result.To.Add(-24 * time.Hour)
	if err := tx.QueryRow(ctx, `SELECT least(count(*),$4::int),count(*)>$4 FROM (
		SELECT 1 FROM omnitrix.events WHERE tenant=$1 AND received_at >= $2 AND received_at < $3
		ORDER BY received_at DESC,id DESC LIMIT $4+1) sampled`,
		tenant, result.From, result.To, aliasImpactLimit).Scan(&result.Scanned, &result.Truncated); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT rule_id::text,version,state,definition FROM omnitrix.detection_versions
		WHERE tenant=$1 AND state IN ('draft','published') AND definition->'sequence'->>'correlation_key' IN ('identity','device')
		ORDER BY definition->>'title',rule_id,version DESC`, tenant)
	if err != nil {
		return err
	}
	type previewRule struct {
		ID         string
		Version    int
		State      string
		Definition detectionDefinition
	}
	rules, err := pgx.CollectRows(rows, pgx.RowToStructByPos[previewRule])
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if !rule.Definition.Enabled {
			continue
		}
		sequence := rule.Definition.Sequence
		previous, proposed := sequence.aliases(before), sequence.aliases(after)
		impact := aliasRuleImpact{ID: rule.ID, Version: rule.Version, Title: rule.Definition.Title, State: rule.State}
		result.Evaluated++
		if result.Scanned == 0 || sameSequenceAliases(previous, proposed) {
			continue
		}
		if err := compareAliasSequence(ctx, tx, tenant, result.From, result.To, sequence, previous, proposed, &impact); err != nil {
			return err
		}
		if impact.Gained != 0 || impact.Lost != 0 {
			result.Rules = append(result.Rules, impact)
		}
	}
	return nil
}

func sameSequenceAliases(a, b []sequenceAlias) bool {
	if len(a) != len(b) {
		return false
	}
	lookup := make(map[entityAlias]string, len(a))
	for _, alias := range a {
		lookup[alias.entityAlias] = alias.Key
	}
	for _, alias := range b {
		if lookup[alias.entityAlias] != alias.Key {
			return false
		}
	}
	return true
}

func compareAliasSequence(ctx context.Context, tx pgx.Tx, tenant string, from, to time.Time,
	sequence *managedSequence, before, after []sequenceAlias, impact *aliasRuleImpact) error {
	// Namespace the entity keys so one execution of the standard sequence matcher
	// evaluates two independent configurations on the same historical sample.
	aliases := make([]sequenceAlias, 0, len(before)+len(after))
	for _, group := range []struct {
		prefix  string
		aliases []sequenceAlias
	}{{"b:", before}, {"a:", after}} {
		for _, alias := range group.aliases {
			alias.Key = group.prefix + alias.Key
			aliases = append(aliases, alias)
		}
	}
	query, args := sequence.historicalQuery(tenant, from, to, aliasImpactLimit, aliases)
	return tx.QueryRow(ctx, query+`, selected AS (
		SELECT DISTINCT ON (left(correlation_key,1),id) *,left(correlation_key,1) AS scenario
		FROM matches ORDER BY left(correlation_key,1),id,correlation_key COLLATE "C"
	), changed AS (
		SELECT s.* FROM selected s WHERE NOT EXISTS (
			SELECT FROM selected other WHERE other.id=s.id AND other.scenario<>s.scenario
		)
	), examples AS (
		SELECT *,row_number() OVER (PARTITION BY scenario ORDER BY at DESC,id) AS ordinal FROM changed
	), evidence AS (
		SELECT scenario,at,id,jsonb_build_object(
			'id',m.id,'source',m.source,'source_event_id',m.source_event_id,'time',m.at,
			'evidence',(SELECT jsonb_agg(jsonb_build_object('id',e.id,'source',e.source,
				'source_event_id',e.source_event_id,'time',(e.normalized->>'time')::bigint)
				ORDER BY (e.normalized->>'time')::bigint,e.id)
				FROM omnitrix.events e WHERE e.tenant=$1 AND e.id=ANY(m.evidence))) AS example
		FROM examples m WHERE ordinal<=5
	) SELECT (SELECT count(*) FROM changed WHERE scenario='a'),(SELECT count(*) FROM changed WHERE scenario='b'),
		coalesce(jsonb_agg(example ORDER BY at DESC,id) FILTER (WHERE scenario='a'),'[]'::jsonb),
		coalesce(jsonb_agg(example ORDER BY at DESC,id) FILTER (WHERE scenario='b'),'[]'::jsonb)
		FROM evidence`, args...).Scan(&impact.Gained, &impact.Lost, &impact.Gains, &impact.Losses)
}
