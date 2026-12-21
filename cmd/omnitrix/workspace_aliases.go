package main

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

const workspaceEntityLimit = 128

type entityIndex map[entityAlias]entityConfig

type workspaceEntity struct {
	ID       string        `json:"id"`
	Aliases  []entityAlias `json:"aliases"`
	Revision string        `json:"revision,omitempty"`
	Conflict bool          `json:"conflict,omitempty"`
}

var errWorkspaceAliasConflict = errors.New("workspace alias conflict")

func readWorkspaceEntities(ctx context.Context, tx pgx.Tx, tenant string) ([]workspaceEntity, error) {
	rows, err := tx.Query(ctx, `SELECT id,aliases,revision::text FROM omnitrix.workspace_entities WHERE tenant=$1 ORDER BY id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []workspaceEntity{}
	for rows.Next() {
		var item workspaceEntity
		if err := rows.Scan(&item.ID, &item.Aliases, &item.Revision); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func configuredEntities(index entityIndex) map[string]workspaceEntity {
	items := make(map[string]workspaceEntity)
	for _, entity := range index {
		items[entity.ID] = workspaceEntity{ID: entity.ID, Aliases: entity.Aliases}
	}
	return items
}

func conflictsWithConfig(item workspaceEntity, configured entityIndex, ids map[string]workspaceEntity) bool {
	if _, exists := ids[item.ID]; exists {
		return true
	}
	return slices.ContainsFunc(item.Aliases, func(alias entityAlias) bool {
		_, exists := configured[alias]
		return exists
	})
}

func readEntityIndex(ctx context.Context, tx pgx.Tx, tenant string, configured entityIndex) (entityIndex, error) {
	items, err := readWorkspaceEntities(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	return mergeEntityIndex(tenant, configured, items), nil
}

func mergeEntityIndex(tenant string, configured entityIndex, items []workspaceEntity) entityIndex {
	if len(items) == 0 {
		return configured
	}
	merged := make(entityIndex, len(configured))
	maps.Copy(merged, configured)
	ids := configuredEntities(configured)
	for _, item := range items {
		if conflictsWithConfig(item, configured, ids) {
			continue
		}
		entity := entityConfig{Tenant: tenant, ID: item.ID, Aliases: item.Aliases}
		for _, alias := range item.Aliases {
			merged[alias] = entity
		}
	}
	return merged
}

func (s server) listWorkspaceAliases(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	configured := s.config.entities[p.Tenant]
	ids := configuredEntities(configured)
	var items []workspaceEntity
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var err error
		items, err = readWorkspaceEntities(ctx, tx, p.Tenant)
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	for i := range items {
		items[i].Conflict = conflictsWithConfig(items[i], configured, ids)
	}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		items = append(items, ids[id])
	}
	reply(w, http.StatusOK, map[string]any{"items": items})
}

func (s server) changeWorkspaceAliases(w http.ResponseWriter, r *http.Request, p session) {
	deleteEntity := r.Method == http.MethodDelete
	input := workspaceEntity{ID: r.PathValue("entity")}
	var body struct {
		Aliases  []entityAlias `json:"aliases,omitempty"`
		Revision string        `json:"revision,omitempty"`
	}
	if !readJSON(w, r, 20<<10, &body) {
		return
	}
	input.Revision, input.Aliases = body.Revision, body.Aliases
	if !identifier.MatchString(input.ID) || (input.Revision != "" && !uuidPattern.MatchString(input.Revision)) ||
		(deleteEntity && (input.Revision == "" || len(input.Aliases) != 0)) {
		problem(w, http.StatusBadRequest, "Use a valid entity ID and revision.")
		return
	}
	seen := make(map[entityAlias]bool)
	if !deleteEntity {
		if len(input.Aliases) < 2 || len(input.Aliases) > 16 {
			problem(w, http.StatusBadRequest, "Provide between 2 and 16 aliases.")
			return
		}
		for i, alias := range input.Aliases {
			normalized, err := normalizeEntityAlias(alias)
			if err != nil {
				problem(w, http.StatusBadRequest, err.Error())
				return
			}
			if seen[normalized] {
				problem(w, http.StatusConflict, "An alias appears more than once in this entity.")
				return
			}
			input.Aliases[i] = normalized
			seen[normalized] = true
		}
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		return s.saveWorkspaceEntity(ctx, tx, p, &input, deleteEntity)
	})
	if errors.Is(err, errWorkspaceAliasConflict) {
		problem(w, http.StatusConflict, "The entity or alias is already assigned, the workspace limit was reached, or this revision is stale. Check the alias list before retrying.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if deleteEntity {
		reply(w, http.StatusOK, map[string]bool{"deleted": true})
		return
	}
	reply(w, http.StatusOK, input)
}

// The caller holds the workspace setup lock for validation and mutation.
func (s server) saveWorkspaceEntity(ctx context.Context, tx pgx.Tx, p session, input *workspaceEntity, deleteEntity bool) error {
	configured := s.config.entities[p.Tenant]
	items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
	if err != nil {
		return err
	}
	previous, err := validateWorkspaceEntity(configured, items, *input, deleteEntity)
	if err != nil {
		return err
	}
	var action string
	switch {
	case deleteEntity:
		action = "deleted"
		_, err = tx.Exec(ctx, `DELETE FROM omnitrix.workspace_entities WHERE tenant=$1 AND id=$2`, p.Tenant, input.ID)
	case previous.ID == "":
		action = "created"
		err = tx.QueryRow(ctx, `INSERT INTO omnitrix.workspace_entities (tenant,id,aliases)
			VALUES ($1,$2,$3) RETURNING revision::text`, p.Tenant, input.ID, input.Aliases).Scan(&input.Revision)
	default:
		action = "updated"
		err = tx.QueryRow(ctx, `UPDATE omnitrix.workspace_entities SET aliases=$3,revision=gen_random_uuid()
			WHERE tenant=$1 AND id=$2 RETURNING revision::text`, p.Tenant, input.ID, input.Aliases).Scan(&input.Revision)
	}
	if err != nil {
		return err
	}
	return auditRead(ctx, tx, p, "entity.aliases_"+action, input.ID, map[string]any{
		"previous_revision": previous.Revision, "revision": input.Revision,
		"previous_alias_count": len(previous.Aliases), "alias_count": len(input.Aliases),
	})
}

func validateWorkspaceEntity(configured entityIndex, items []workspaceEntity, input workspaceEntity, deleteEntity bool) (workspaceEntity, error) {
	var previous workspaceEntity
	for _, item := range items {
		if item.ID == input.ID {
			previous = item
			continue
		}
		if slices.ContainsFunc(item.Aliases, func(a entityAlias) bool { return slices.Contains(input.Aliases, a) }) {
			return previous, errWorkspaceAliasConflict
		}
	}
	if previous.Revision != strings.ToLower(input.Revision) || (previous.ID == "" && len(items) >= workspaceEntityLimit) ||
		(!deleteEntity && conflictsWithConfig(input, configured, configuredEntities(configured))) {
		return previous, errWorkspaceAliasConflict
	}
	return previous, nil
}
