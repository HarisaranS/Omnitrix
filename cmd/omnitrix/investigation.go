package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/defender"
	"github.com/jackc/pgx/v5"
)

type entityAlias struct {
	Source         string `json:"source"`
	Actor          string `json:"actor,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	ProviderTenant string `json:"provider_tenant_id,omitempty"`
}

type entityConfig struct {
	Tenant  string        `json:"tenant"`
	ID      string        `json:"id"`
	Aliases []entityAlias `json:"aliases"`
}

func (cfg *configuration) indexEntities() error {
	cfg.entities = make(map[string]map[entityAlias]entityConfig)
	ids := make(map[string]map[string]bool)
	tenants := make(map[string]bool, len(cfg.Tenants))
	for _, tenant := range cfg.Tenants {
		tenants[tenant] = true
	}
	for _, entity := range cfg.Entities {
		if !tenants[entity.Tenant] || !identifier.MatchString(entity.ID) || len(entity.Aliases) < 2 || len(entity.Aliases) > 16 {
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
		for i, alias := range entity.Aliases {
			normalized, err := normalizeEntityAlias(alias)
			if err != nil {
				return err
			}
			entity.Aliases[i] = normalized
			if _, exists := cfg.entities[entity.Tenant][normalized]; exists {
				return errors.New("entity alias already assigned in tenant")
			}
			cfg.entities[entity.Tenant][normalized] = entity
		}
	}
	return nil
}

func normalizeEntityAlias(alias entityAlias) (entityAlias, error) {
	if alias.DeviceID != "" {
		if alias.Actor != "" || !identifier.MatchString(alias.Source) || alias.Source == setupTestSource ||
			!validAliasValue(alias.DeviceID, 128) || !defender.TenantID.MatchString(alias.ProviderTenant) {
			return alias, errors.New("Device aliases require a collector source, Defender device ID, and Microsoft tenant ID.")
		}
		alias.ProviderTenant = strings.ToLower(alias.ProviderTenant)
	} else if !identifier.MatchString(alias.Source) || alias.Source == setupTestSource ||
		alias.ProviderTenant != "" || !validAliasValue(alias.Actor, 256) {
		return alias, errors.New("Identity aliases require a collector source and exact actor.")
	}
	return alias, nil
}

func validAliasValue(value string, limit int) bool {
	return value != "" && len(value) <= limit && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

type investigation struct {
	Actor         string     `json:"actor,omitempty"`
	EntityIDs     []string   `json:"entity_ids,omitempty"`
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
		if result.Seed.Event.Endpoint == nil {
			result.Actor = result.Seed.Event.Actor
		}
		entities, err := readEntityIndex(ctx, tx, p.Tenant, s.config.entities[p.Tenant])
		if err != nil {
			return err
		}
		_, result.EntityIDs = entities.correlationAliases(result.Seed)
		if len(result.EntityIDs) == 1 {
			result.EntityID = result.EntityIDs[0]
		}
		result.Related, result.Truncated, err = entities.correlateEvents(ctx, tx, p.Tenant, result.Seed, result.WindowMinutes, pageSize)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "investigation.read", id, map[string]any{
			"related_count": len(result.Related), "entity_id": result.EntityID, "entity_ids": result.EntityIDs,
		})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func eventAliases(source string, event normalizedEvent) []entityAlias {
	if endpoint := event.Endpoint; endpoint != nil {
		var aliases []entityAlias
		providerTenant := strings.ToLower(endpoint.TenantID)
		for _, device := range endpoint.Devices {
			if device.ID != "" {
				aliases = append(aliases, entityAlias{Source: source, DeviceID: device.ID, ProviderTenant: providerTenant})
			}
		}
		return aliases
	}
	if strings.TrimSpace(event.Actor) != "" {
		return []entityAlias{{Source: source, Actor: event.Actor}}
	}
	return nil
}

func (entities entityIndex) correlationAliases(seed eventRow) ([]entityAlias, []string) {
	aliases := map[entityAlias]bool{}
	groups := map[string]bool{}
	for _, key := range eventAliases(seed.Source, seed.Event) {
		aliases[key] = true
		entity := entities[key]
		if entity.ID == "" || groups[entity.ID] {
			continue
		}
		groups[entity.ID] = true
		for _, alias := range entity.Aliases {
			aliases[alias] = true
		}
	}
	return slices.Collect(maps.Keys(aliases)), slices.Sorted(maps.Keys(groups))
}

func (entities entityIndex) correlateEvents(ctx context.Context, tx pgx.Tx, tenant string, seed eventRow, minutes, limit int) ([]eventRow, bool, error) {
	aliases, _ := entities.correlationAliases(seed)
	if len(aliases) == 0 {
		return []eventRow{}, false, nil
	}
	data, err := json.Marshal(aliases)
	if err != nil {
		return nil, false, err
	}
	window := int64(minutes) * time.Minute.Milliseconds()
	// Read at most limit+1 candidates per alias before merging overlapping device matches.
	rows, err := tx.Query(ctx, `WITH aliases AS (
		SELECT * FROM jsonb_to_recordset($2::jsonb) AS a(source text, actor text, device_id text, provider_tenant_id text)
	), bounds AS (
		SELECT DISTINCT id,event_time FROM (
			SELECT match.* FROM aliases a CROSS JOIN LATERAL (
				SELECT c.id,(c.normalized->>'time')::bigint AS event_time FROM omnitrix.events c
				WHERE c.tenant=$1 AND c.source=a.source AND c.id<>$3 AND c.normalized->>'actor'=a.actor
				AND NOT (c.normalized ? 'endpoint')
				AND (c.normalized->>'time')::bigint BETWEEN $4 AND $5
				ORDER BY event_time DESC,c.id DESC LIMIT $6
			) match WHERE a.actor IS NOT NULL
			UNION ALL
			SELECT match.* FROM aliases a CROSS JOIN LATERAL (
				SELECT c.id,(c.normalized->>'time')::bigint AS event_time FROM omnitrix.events c
				WHERE c.tenant=$1 AND c.source=a.source AND c.id<>$3 AND c.normalized ? 'endpoint'
				AND lower(c.normalized->'endpoint'->>'provider_tenant_id')=a.provider_tenant_id
				AND (c.normalized->'endpoint'->'devices') @> jsonb_build_array(jsonb_build_object('id',a.device_id))
				AND (c.normalized->>'time')::bigint BETWEEN $4 AND $5
				ORDER BY event_time DESC,c.id DESC LIMIT $6
			) match WHERE a.device_id IS NOT NULL
		) candidates ORDER BY event_time DESC,id DESC LIMIT $6
	) SELECT `+eventFields+`
	FROM bounds b JOIN omnitrix.events e ON e.tenant=$1 AND e.id=b.id
	ORDER BY b.event_time DESC,b.id DESC`, tenant, data, seed.ID, seed.Event.Time-window, seed.Event.Time+window, limit+1)
	if err != nil {
		return nil, false, err
	}
	events, err := scanEvents(rows)
	if err != nil {
		return nil, false, err
	}
	return events[:min(len(events), limit)], len(events) > limit, nil
}
