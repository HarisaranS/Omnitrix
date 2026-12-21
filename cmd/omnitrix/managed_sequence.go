package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type sequenceStep struct {
	ClassUID int    `json:"class_uid"`
	Activity *int   `json:"activity_id,omitempty"`
	Status   *int   `json:"status_id,omitempty"`
	Source   string `json:"source,omitempty"`
	Count    int    `json:"count"`
}

const (
	sequenceActor    = "actor"
	sequenceIdentity = "identity"
	sequenceDevice   = "device"
)

type managedSequence struct {
	Key     string         `json:"correlation_key,omitempty"`
	Minutes int            `json:"window_minutes"`
	Steps   []sequenceStep `json:"steps"`
}

func (s managedSequence) valid() bool {
	switch s.Key {
	case "", sequenceActor, sequenceIdentity, sequenceDevice:
	default:
		return false
	}
	if s.Minutes < 1 || s.Minutes > 1440 || len(s.Steps) < 2 || len(s.Steps) > 5 || s.Steps[len(s.Steps)-1].Count != 1 {
		return false
	}
	for _, step := range s.Steps {
		if step.ClassUID < 1 || step.ClassUID > 2147483647 || step.Count < 1 || step.Count > 20 ||
			(step.Source != "" && !identifier.MatchString(step.Source)) {
			return false
		}
		for _, value := range []*int{step.Activity, step.Status} {
			if value != nil && (*value < 0 || *value > 2147483647) {
				return false
			}
		}
	}
	return true
}

func (s sequenceStep) matches(source string, e normalizedEvent) bool {
	return s.ClassUID == e.ClassUID && (s.Source == "" || s.Source == source) &&
		(s.Activity == nil || e.ActivityID != nil && *s.Activity == *e.ActivityID) &&
		(s.Status == nil || e.StatusID != nil && *s.Status == *e.StatusID)
}

// Each step consumes the latest qualifying events strictly before the following step.
func (s managedSequence) query(cte, terminals string, args []any) (string, []any) {
	param := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	predicate := func(alias string, step sequenceStep) string {
		conditions := []string{alias + ".class_uid=" + param(fmt.Sprint(step.ClassUID))}
		if step.Activity != nil {
			conditions = append(conditions, alias+".activity="+param(fmt.Sprint(*step.Activity)))
		}
		if step.Status != nil {
			conditions = append(conditions, alias+".status="+param(fmt.Sprint(*step.Status)))
		}
		if step.Source != "" {
			conditions = append(conditions, alias+".source="+param(step.Source))
		}
		return strings.Join(conditions, " AND ")
	}
	window := param(int64(s.Minutes) * 60000)
	var sql strings.Builder
	sql.WriteString(cte)
	before := "t.at"
	var evidence []string
	var joins strings.Builder
	distinct := ""
	if s.usesAliases() {
		distinct = "DISTINCT "
	}
	for i := len(s.Steps) - 2; i >= 0; i-- {
		step := s.Steps[i]
		alias := fmt.Sprintf("step%d", i)
		evidence = append(evidence, alias+".ids")
		fmt.Fprintf(&joins, ` JOIN LATERAL (
			SELECT min(at) AS first_at,array_agg(id ORDER BY at,id) AS ids
			FROM (SELECT %se.id,e.at FROM candidates e WHERE e.correlation_key=t.correlation_key
				AND e.at >= t.at-%s::bigint AND e.at < %s AND %s ORDER BY e.at DESC,e.id DESC LIMIT %d) selected
			HAVING count(*)=%d
		) %s ON true`, distinct, window, before, predicate("e", step), step.Count, step.Count, alias)
		before = alias + ".first_at"
	}
	terminal := predicate("t", s.Steps[len(s.Steps)-1])
	fmt.Fprintf(&sql, `, matches AS (
		SELECT t.id,t.source,t.source_event_id,t.at,t.correlation_key,%s AS evidence
		FROM (%s AND %s) t %s
	)`, strings.Join(evidence, " || "), terminals, terminal, joins.String())
	return sql.String(), args
}

const sequenceColumns = `e.id,e.source,e.source_event_id,(e.normalized->>'time')::bigint AS at,
	e.normalized->>'class_uid' AS class_uid,e.normalized->>'activity_id' AS activity,e.normalized->>'status_id' AS status`

type sequenceAlias struct {
	entityAlias
	Key string `json:"key"`
}

func (s managedSequence) usesAliases() bool {
	return s.Key == sequenceIdentity || s.Key == sequenceDevice
}

func (s managedSequence) acceptsAlias(alias entityAlias) bool {
	return s.Key == sequenceDevice && alias.DeviceID != "" || s.Key == sequenceIdentity && alias.Actor != ""
}

func (s managedSequence) aliases(entities map[entityAlias]entityConfig) []sequenceAlias {
	aliases := make([]sequenceAlias, 0)
	for alias, entity := range entities {
		if s.acceptsAlias(alias) {
			aliases = append(aliases, sequenceAlias{entityAlias: alias, Key: entity.ID})
		}
	}
	return aliases
}

// Restrict live lookups to configured groups touched by the current batch.
func (s managedSequence) collectLiveAliases(source string, event normalizedEvent,
	entities map[entityAlias]entityConfig, groups map[string]bool, aliases *[]sequenceAlias) bool {
	if !s.usesAliases() {
		return strings.TrimSpace(event.Actor) != ""
	}
	found := false
	for _, alias := range eventAliases(source, event) {
		entity, exists := entities[alias]
		if !exists || !s.acceptsAlias(alias) {
			continue
		}
		found = true
		if groups[entity.ID] {
			continue
		}
		groups[entity.ID] = true
		for _, member := range entity.Aliases {
			if s.acceptsAlias(member) {
				*aliases = append(*aliases, sequenceAlias{entityAlias: member, Key: entity.ID})
			}
		}
	}
	return found
}

func (s managedSequence) candidateSQL(bounds string, args []any, aliases []sequenceAlias) (string, []any) {
	key := "e.normalized->>'actor'"
	from := "omnitrix.events e"
	filter := "coalesce(e.normalized->>'actor','')<>''"
	if s.usesAliases() {
		args = append(args, aliases)
		key = "a.key"
		from += fmt.Sprintf(` JOIN jsonb_to_recordset($%d::jsonb) AS a(source text,actor text,device_id text,provider_tenant_id text,key text)
			ON a.source=e.source`, len(args))
		filter = "e.normalized->>'actor'=a.actor AND NOT (e.normalized ? 'endpoint')"
		if s.Key == sequenceDevice {
			filter = `e.normalized ? 'endpoint' AND lower(e.normalized->'endpoint'->>'provider_tenant_id')=a.provider_tenant_id
				AND (e.normalized->'endpoint'->'devices') @> jsonb_build_array(jsonb_build_object('id',a.device_id))`
		}
	}
	return "candidates AS NOT MATERIALIZED (SELECT " + sequenceColumns + "," + key + " AS correlation_key FROM " +
		from + " WHERE e.tenant=$1 AND " + filter + bounds + ")", args
}

func (r rule) sequenceBatch(tenant string, changed []string, aliases []sequenceAlias) (string, []any) {
	candidates, args := r.sequence.candidateSQL("", []any{tenant, changed, r.ID, r.Version, r.Title, r.Level,
		r.suppressionMinutes, int64(r.sequence.Minutes) * 60000}, aliases)
	cte := "WITH " + candidates + `, changed AS MATERIALIZED (
		SELECT DISTINCT correlation_key,at FROM candidates WHERE id=ANY($2::uuid[])
	)`
	query, args := r.sequence.query(cte, `SELECT DISTINCT t.* FROM changed c JOIN candidates t ON t.correlation_key=c.correlation_key
		WHERE t.at >= c.at AND t.at <= c.at+$8::bigint AND NOT EXISTS (
			SELECT FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=t.id AND a.rule_id=$3 AND a.rule_version=$4
		)`, args)
	suppressionSource := "source"
	if r.sequence.usesAliases() {
		suppressionSource = "''"
	}
	return query + `, selected AS (
		SELECT DISTINCT ON (id) * FROM matches WHERE id=ANY($2::uuid[]) OR evidence && $2::uuid[]
		ORDER BY id,correlation_key COLLATE "C"
	), opened AS (
		INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity,suppression_source,suppression_actor,suppression_bucket)
		SELECT $1,id,$3,$4,$5,$6,CASE WHEN $7::int>0 THEN ` + suppressionSource + ` END,CASE WHEN $7>0 THEN correlation_key END,
			floor(extract(epoch FROM transaction_timestamp()) / nullif($7::int * 60,0))::bigint
		FROM selected ORDER BY ` + suppressionSource + `::text,correlation_key,at,id ON CONFLICT DO NOTHING RETURNING id,event_id
	)
	INSERT INTO omnitrix.alert_sequence_events (tenant,alert_id,event_id)
	SELECT $1,o.id,unnest(m.evidence) FROM opened o JOIN selected m ON m.id=o.event_id`, args
}

func (sequence managedSequence) historicalQuery(tenant string, from, to time.Time, limit int, aliases []sequenceAlias) (string, []any) {
	candidates, args := sequence.candidateSQL(` AND e.received_at >= $2 AND e.received_at < $3
		AND (e.received_at,e.id) >= (SELECT received_at,id FROM cutoff)`,
		[]any{tenant, from, to, limit}, aliases)
	return sequence.query(`WITH sample AS MATERIALIZED (
		SELECT received_at,id FROM omnitrix.events
		WHERE tenant=$1 AND received_at >= $2 AND received_at < $3 ORDER BY received_at DESC,id DESC LIMIT $4+1
	), cutoff AS (
		SELECT received_at,id FROM (SELECT * FROM sample ORDER BY received_at DESC,id DESC LIMIT $4) bounded
		ORDER BY received_at,id LIMIT 1
	), `+candidates, `SELECT DISTINCT t.* FROM candidates t WHERE true`, args)
}

func previewSequence(ctx context.Context, tx pgx.Tx, tenant string, sequence *managedSequence, result *dryRunResult, aliases []sequenceAlias) error {
	query, args := sequence.historicalQuery(tenant, result.From, result.To, dryRunLimit, aliases)
	return tx.QueryRow(ctx, query+`, selected AS (
		SELECT DISTINCT ON (id) * FROM matches ORDER BY id,correlation_key COLLATE "C"
	), examples AS (
		SELECT * FROM selected ORDER BY at DESC,id LIMIT 20
	)
	SELECT least((SELECT count(*) FROM sample),$4::int), (SELECT count(*) FROM sample)>$4,
		(SELECT count(*) FROM selected), coalesce((SELECT jsonb_agg(jsonb_build_object(
			'id',m.id,'source',m.source,'source_event_id',m.source_event_id,'time',m.at,
			'evidence',(SELECT jsonb_agg(jsonb_build_object('id',e.id,'source',e.source,
				'source_event_id',e.source_event_id,'time',(e.normalized->>'time')::bigint) ORDER BY (e.normalized->>'time')::bigint,e.id)
				FROM omnitrix.events e WHERE e.tenant=$1 AND e.id=ANY(m.evidence))) ORDER BY m.at DESC,m.id)
			FROM examples m),'[]'::jsonb)`, args...).Scan(&result.Scanned, &result.Truncated, &result.Matched, &result.Examples)
}
