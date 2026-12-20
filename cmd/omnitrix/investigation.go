package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

type entityAlias struct {
	Source string `json:"source"`
	Actor  string `json:"actor"`
}

type entityConfig struct {
	Tenant  string        `json:"tenant"`
	ID      string        `json:"id"`
	Aliases []entityAlias `json:"aliases"`
}

func (cfg *configuration) indexEntities(sources map[string]map[string]int) error {
	cfg.entities = make(map[string]map[entityAlias]entityConfig)
	ids := make(map[string]map[string]bool)
	for _, entity := range cfg.Entities {
		if !identifier.MatchString(entity.ID) || len(entity.Aliases) < 2 || len(entity.Aliases) > 16 {
			return errors.New("entity requires a valid ID and between 2 and 16 aliases")
		}
		if cfg.entities[entity.Tenant] == nil {
			cfg.entities[entity.Tenant] = make(map[entityAlias]entityConfig)
			ids[entity.Tenant] = make(map[string]bool)
		}
		if ids[entity.Tenant][entity.ID] {
			return errors.New("duplicate entity ID in tenant")
		}
		ids[entity.Tenant][entity.ID] = true
		for _, alias := range entity.Aliases {
			if sources[entity.Tenant][alias.Source] == 0 || alias.Actor == "" || len(alias.Actor) > 256 ||
				strings.TrimSpace(alias.Actor) != alias.Actor || strings.ContainsFunc(alias.Actor, unicode.IsControl) {
				return errors.New("entity alias requires a configured source in the tenant and a valid actor")
			}
			if _, exists := cfg.entities[entity.Tenant][alias]; exists {
				return errors.New("entity alias already assigned in tenant")
			}
			cfg.entities[entity.Tenant][alias] = entity
		}
	}
	return nil
}

type investigation struct {
	Actor         string     `json:"actor,omitempty"`
	EntityID      string     `json:"entity_id,omitempty"`
	Seed          eventRow   `json:"seed"`
	WindowMinutes int        `json:"window_minutes"`
	Related       []eventRow `json:"related"`
	Truncated     bool       `json:"truncated"`
}

func (s server) investigation(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	result := investigation{WindowMinutes: 15}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+eventFields+`
			FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id) = (e.tenant,e.id)
			WHERE a.tenant=$1 AND a.id=$2`, p.Tenant, id).Scan(eventTargets(&result.Seed)...)
		if err != nil {
			return err
		}
		result.Actor = result.Seed.Event.Actor
		key := entityAlias{Source: result.Seed.Source, Actor: result.Actor}
		result.EntityID = s.config.entities[p.Tenant][key].ID
		result.Related, result.Truncated, err = s.config.correlateEvents(ctx, tx, p.Tenant, result.Seed, result.WindowMinutes, pageSize)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "investigation.read", id, map[string]any{
			"related_count": len(result.Related), "entity_id": result.EntityID,
		})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func (cfg configuration) correlateEvents(ctx context.Context, tx pgx.Tx, tenant string, seed eventRow, minutes, limit int) ([]eventRow, bool, error) {
	if strings.TrimSpace(seed.Event.Actor) == "" {
		return []eventRow{}, false, nil
	}
	key := entityAlias{Source: seed.Source, Actor: seed.Event.Actor}
	aliases := cfg.entities[tenant][key].Aliases
	if len(aliases) == 0 {
		aliases = []entityAlias{key}
	}
	sources := make([]string, 0, len(aliases))
	actors := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		sources = append(sources, alias.Source)
		actors = append(actors, alias.Actor)
	}
	window := int64(minutes) * time.Minute.Milliseconds()
	// Each alias reads at most limit+1 index entries before the final merge (plus the excluded seed).
	rows, err := tx.Query(ctx, `SELECT `+eventFields+`
		FROM unnest($2::text[], $3::text[]) AS aliases(source,actor)
		CROSS JOIN LATERAL (
			SELECT candidate.* FROM omnitrix.events candidate
			WHERE candidate.tenant=$1 AND candidate.source=aliases.source
			AND candidate.normalized->>'actor'=aliases.actor AND candidate.id<>$4
			AND (candidate.normalized->>'time')::bigint BETWEEN $5 AND $6
			ORDER BY (candidate.normalized->>'time')::bigint DESC, candidate.id DESC LIMIT $7
		) e ORDER BY (e.normalized->>'time')::bigint DESC, e.id DESC LIMIT $7`,
		tenant, sources, actors, seed.ID, seed.Event.Time-window, seed.Event.Time+window, limit+1)
	if err != nil {
		return nil, false, err
	}
	events, err := scanEvents(rows)
	if err != nil {
		return nil, false, err
	}
	return events[:min(len(events), limit)], len(events) > limit, nil
}
