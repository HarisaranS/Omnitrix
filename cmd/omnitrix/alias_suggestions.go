package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	aliasSampleLimit     = 2000
	aliasSuggestionLimit = 50
	aliasLookback        = 7 * 24 * time.Hour
)

type aliasObservation struct {
	Alias    entityAlias `json:"alias"`
	EventID  string      `json:"event_id"`
	SourceID string      `json:"source_event_id"`
	Time     int64       `json:"time"`
}

func containsSuggestedAlias(event eventRow, alias entityAlias) bool {
	return slices.Contains(suggestibleAliases(event), alias)
}

type aliasSuggestion struct {
	Evidence [2]aliasObservation `json:"evidence"`
	EntityID string              `json:"entity_id,omitempty"`
	Revision string              `json:"revision,omitempty"`
}

var errAliasEvidence = errors.New("invalid alias suggestion evidence")

func suggestibleAliases(event eventRow) []entityAlias {
	aliases := eventAliases(event.Source, event.Event)
	return slices.DeleteFunc(aliases, func(alias entityAlias) bool {
		_, err := normalizeEntityAlias(alias)
		return err != nil
	})
}

// A signal excludes the connector name, but retains the Microsoft tenant for device IDs.
func aliasSignal(alias entityAlias) entityAlias {
	alias.Source = ""
	return alias
}

func sameAliasSignal(a, b entityAlias) bool {
	return a.Source != b.Source && aliasSignal(a) == aliasSignal(b)
}

func readAliasObservations(ctx context.Context, tx pgx.Tx, tenant string, since time.Time, ids []string, lock bool) ([]eventRow, error) {
	query := `SELECT e.id::text,e.source,e.source_event_id,e.received_at,jsonb_build_object(
		'time',e.normalized->'time','actor',e.normalized->>'actor',
		'endpoint',CASE WHEN e.normalized ? 'endpoint' THEN jsonb_build_object(
			'provider_tenant_id',e.normalized->'endpoint'->>'provider_tenant_id',
			'devices',e.normalized->'endpoint'->'devices') END),NULL::text
		FROM omnitrix.events e WHERE e.tenant=$1 AND e.received_at >= $2`
	args := []any{tenant, since}
	if ids != nil {
		query += " AND e.id=ANY($3::uuid[]) ORDER BY e.id"
		if lock {
			query += " FOR SHARE OF e"
		}
		args = append(args, ids)
	} else {
		query += " ORDER BY e.received_at DESC,e.id DESC LIMIT $3"
		args = append(args, aliasSampleLimit)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

type suggestionAssignments struct {
	owners   map[entityAlias]string
	editable map[string]workspaceEntity
}

func newSuggestionAssignments(configured entityIndex, items []workspaceEntity) suggestionAssignments {
	result := suggestionAssignments{owners: make(map[entityAlias]string), editable: make(map[string]workspaceEntity)}
	for alias, entity := range configured {
		result.owners[alias] = entity.ID
	}
	ids := configuredEntities(configured)
	for _, item := range items {
		if !conflictsWithConfig(item, configured, ids) {
			result.editable[item.ID] = item
		}
		for _, alias := range item.Aliases {
			if _, exists := result.owners[alias]; !exists {
				result.owners[alias] = item.ID
			}
		}
	}
	return result
}

func (a suggestionAssignments) target(first, second entityAlias) (workspaceEntity, bool) {
	left, right := a.owners[first], a.owners[second]
	if left != "" && right != "" {
		return workspaceEntity{}, false
	}
	id := left
	if id == "" {
		id = right
	}
	if id == "" {
		return workspaceEntity{}, true
	}
	item, editable := a.editable[id]
	return item, editable && len(item.Aliases) < 16
}

func (s server) listAliasSuggestions(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	result := struct {
		Items []aliasSuggestion `json:"items"`
	}{Items: []aliasSuggestion{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		assignments := newSuggestionAssignments(s.config.entities[p.Tenant], items)
		events, err := readAliasObservations(ctx, tx, p.Tenant, time.Now().Add(-aliasLookback), nil, false)
		if err != nil {
			return err
		}
		observations := make([]aliasObservation, 0, len(events))
		seen := make(map[entityAlias]bool)
		var aliases []entityAlias
		for _, event := range events {
			for _, alias := range suggestibleAliases(event) {
				if seen[alias] {
					continue
				}
				seen[alias] = true
				aliases = append(aliases, alias)
				observations = append(observations, aliasObservation{
					Alias: alias, EventID: event.ID, SourceID: event.SourceID, Time: event.Event.Time,
				})
			}
		}
		if len(aliases) < 2 {
			return nil
		}
		rejected, err := readRejectedAliases(ctx, tx, p.Tenant, aliases)
		if err != nil {
			return err
		}
		bySignal := make(map[entityAlias][]aliasObservation)
		suggested := make(map[entityAlias]bool)
		for _, current := range observations {
			signal := aliasSignal(current.Alias)
			if suggested[signal] {
				continue
			}
			earlier := bySignal[signal]
			for _, match := range earlier {
				if rejected[canonicalAliasPair(match.Alias, current.Alias)] {
					continue
				}
				target, ok := assignments.target(match.Alias, current.Alias)
				if !ok {
					continue
				}
				result.Items = append(result.Items, aliasSuggestion{
					Evidence: [2]aliasObservation{match, current}, EntityID: target.ID, Revision: target.Revision,
				})
				suggested[signal] = true
				break
			}
			if len(result.Items) == aliasSuggestionLimit {
				return nil
			}
			bySignal[signal] = append(earlier, current)
		}
		return nil
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

type aliasApprovalInput struct {
	EntityID string             `json:"entity_id"`
	Revision string             `json:"revision,omitempty"`
	Evidence []aliasEvidenceRef `json:"evidence"`
}

func (input aliasApprovalInput) valid() bool {
	return identifier.MatchString(input.EntityID) && (input.Revision == "" || uuidPattern.MatchString(input.Revision)) &&
		validAliasEvidence(input.Evidence)
}

func (input aliasApprovalInput) proposedEntity(configured entityIndex, items []workspaceEntity) (workspaceEntity, []entityAlias, error) {
	first, second := input.Evidence[0].Alias, input.Evidence[1].Alias
	target, ok := newSuggestionAssignments(configured, items).target(first, second)
	if !ok || (target.ID != "" && target.ID != input.EntityID) || target.Revision != input.Revision {
		return workspaceEntity{}, nil, errWorkspaceAliasConflict
	}
	entity := workspaceEntity{ID: input.EntityID, Revision: input.Revision, Aliases: slices.Clone(target.Aliases)}
	added := make([]entityAlias, 0, 2)
	for _, alias := range []entityAlias{first, second} {
		if !slices.Contains(entity.Aliases, alias) {
			entity.Aliases = append(entity.Aliases, alias)
			added = append(added, alias)
		}
	}
	return entity, added, nil
}

func (s server) approveAliasSuggestion(w http.ResponseWriter, r *http.Request, p session) {
	var input aliasApprovalInput
	if !readJSON(w, r, 4096, &input) {
		return
	}
	if !input.valid() {
		problem(w, http.StatusBadRequest, "Choose a valid entity and two matching observations from different collectors.")
		return
	}
	ctx := r.Context()
	ids := []string{input.Evidence[0].EventID, input.Evidence[1].EventID}
	pair := canonicalAliasPair(input.Evidence[0].Alias, input.Evidence[1].Alias)
	var applied workspaceEntity
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		if rejected, err := aliasRejected(ctx, tx, p.Tenant, pair); err != nil {
			return err
		} else if rejected {
			return errAliasRejected
		}
		evidence, err := verifyAliasEvidence(ctx, tx, p.Tenant, input.Evidence, true)
		if err != nil {
			return err
		}
		items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		var added []entityAlias
		applied, added, err = input.proposedEntity(s.config.entities[p.Tenant], items)
		if err != nil {
			return err
		}
		if err := s.saveWorkspaceEntity(ctx, tx, p, &applied, false); err != nil {
			return err
		}
		var decisionID string
		err = tx.QueryRow(ctx, `INSERT INTO omnitrix.alias_suggestion_decisions
			(tenant,actor,decision,pair,evidence,entity_id,applied_revision,added_aliases)
			VALUES ($1,$2,'approved',$3,$4,$5,$6,$7) RETURNING id::text`,
			p.Tenant, p.actor(), pair, evidence, applied.ID, applied.Revision, added).Scan(&decisionID)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "entity.alias_suggestion_approved", input.EntityID, map[string]any{
			"event_ids": ids, "revision": applied.Revision, "decision_id": decisionID,
		})
	})
	if err != nil {
		aliasDecisionError(w, err)
		return
	}
	reply(w, http.StatusOK, applied)
}
