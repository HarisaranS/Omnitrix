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

func readAliasObservations(ctx context.Context, tx pgx.Tx, tenant string, since time.Time, ids []string) ([]eventRow, error) {
	query := `SELECT e.id::text,e.source,e.source_event_id,e.received_at,jsonb_build_object(
		'time',e.normalized->'time','actor',e.normalized->>'actor',
		'endpoint',CASE WHEN e.normalized ? 'endpoint' THEN jsonb_build_object(
			'provider_tenant_id',e.normalized->'endpoint'->>'provider_tenant_id',
			'devices',e.normalized->'endpoint'->'devices') END),NULL::text
		FROM omnitrix.events e WHERE e.tenant=$1 AND e.received_at >= $2`
	args := []any{tenant, since}
	if ids != nil {
		query += " AND e.id=ANY($3::uuid[]) ORDER BY e.id FOR SHARE OF e"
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
		events, err := readAliasObservations(ctx, tx, p.Tenant, time.Now().Add(-aliasLookback), nil)
		if err != nil {
			return err
		}
		bySignal := make(map[entityAlias][]aliasObservation)
		suggested := make(map[entityAlias]bool)
		for _, event := range events {
			for _, alias := range suggestibleAliases(event) {
				signal := aliasSignal(alias)
				if suggested[signal] {
					continue
				}
				earlier := bySignal[signal]
				if slices.ContainsFunc(earlier, func(item aliasObservation) bool { return item.Alias == alias }) {
					continue
				}
				current := aliasObservation{Alias: alias, EventID: event.ID, SourceID: event.SourceID, Time: event.Event.Time}
				for _, match := range earlier {
					target, ok := assignments.target(match.Alias, alias)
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
		}
		return nil
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func (s server) approveAliasSuggestion(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		EntityID string `json:"entity_id"`
		Revision string `json:"revision,omitempty"`
		Evidence []struct {
			EventID string      `json:"event_id"`
			Alias   entityAlias `json:"alias"`
		} `json:"evidence"`
	}
	if !readJSON(w, r, 4096, &input) {
		return
	}
	if !identifier.MatchString(input.EntityID) || (input.Revision != "" && !uuidPattern.MatchString(input.Revision)) ||
		len(input.Evidence) != 2 || !uuidPattern.MatchString(input.Evidence[0].EventID) ||
		!uuidPattern.MatchString(input.Evidence[1].EventID) || input.Evidence[0].EventID == input.Evidence[1].EventID ||
		!sameAliasSignal(input.Evidence[0].Alias, input.Evidence[1].Alias) {
		problem(w, http.StatusBadRequest, "Choose a valid entity and two matching observations from different collectors.")
		return
	}
	ctx := r.Context()
	ids := []string{input.Evidence[0].EventID, input.Evidence[1].EventID}
	var applied workspaceEntity
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		events, err := readAliasObservations(ctx, tx, p.Tenant, time.Now().Add(-aliasLookback), ids)
		if err != nil {
			return err
		}
		if len(events) != 2 {
			return errAliasEvidence
		}
		for _, observation := range input.Evidence {
			if !slices.ContainsFunc(events, func(event eventRow) bool {
				return event.ID == observation.EventID && slices.Contains(suggestibleAliases(event), observation.Alias)
			}) {
				return errAliasEvidence
			}
		}
		items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		first, second := input.Evidence[0].Alias, input.Evidence[1].Alias
		target, ok := newSuggestionAssignments(s.config.entities[p.Tenant], items).target(first, second)
		if !ok || (target.ID != "" && target.ID != input.EntityID) || target.Revision != input.Revision {
			return errWorkspaceAliasConflict
		}
		applied = workspaceEntity{ID: input.EntityID, Revision: input.Revision, Aliases: target.Aliases}
		for _, alias := range []entityAlias{first, second} {
			if !slices.Contains(applied.Aliases, alias) {
				applied.Aliases = append(applied.Aliases, alias)
			}
		}
		if err := s.saveWorkspaceEntity(ctx, tx, p, &applied, false); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "entity.alias_suggestion_approved", input.EntityID, map[string]any{
			"event_ids": ids, "revision": applied.Revision,
		})
	})
	switch {
	case errors.Is(err, errAliasEvidence):
		problem(w, http.StatusConflict, "The observations are unavailable or no longer support this suggestion. Refresh suggestions.")
	case errors.Is(err, errWorkspaceAliasConflict):
		problem(w, http.StatusConflict, "Alias assignments changed or the entity is unavailable. Refresh suggestions.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, applied)
	}
}
