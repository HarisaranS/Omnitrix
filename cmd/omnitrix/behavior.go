package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const behaviorThreshold = 60
const behaviorLimit = 4096
const behaviorRuleID = "ec24a493-91c5-4a95-9328-a0f19ec76864"

type behaviorKey struct{ Kind, Source, Provider, Entity string }
type observation struct {
	ID       string
	At       time.Time
	Activity string
	Adverse  bool
	Pending  bool
}
type riskReason struct {
	Label       string `json:"label"`
	Points      int    `json:"points"`
	Explanation string `json:"explanation"`
}
type behaviorAssessment struct {
	Version  int          `json:"version"`
	Learning bool         `json:"learning"`
	Limited  bool         `json:"limited"`
	Observed int          `json:"observed"`
	Adverse  int          `json:"adverse"`
	History  int          `json:"history"`
	Days     int          `json:"days"`
	Peak     int          `json:"peak"`
	Hours    [24]int      `json:"hours"`
	Reasons  []riskReason `json:"reasons"`
	Events   []string     `json:"events,omitempty"`
}

// Compare a UTC hour only with earlier complete UTC days. A burst cannot
// train its own baseline. Input is newest first with a stable event-ID tie break.
func scoreBehavior(kind string, hour time.Time, observations []observation, limited bool) (int, behaviorAssessment) {
	a := behaviorAssessment{Version: 1, Limited: limited, Reasons: []riskReason{}}
	day := hour.UTC().Truncate(24 * time.Hour)
	start := day.AddDate(0, 0, -28)
	days := map[time.Time]bool{}
	buckets := map[time.Time]int{}
	activities := map[string]bool{}
	current := map[string]bool{}
	pastAdverse := 0
	for _, o := range observations {
		at := o.At.UTC()
		if at.Truncate(time.Hour) == hour {
			a.Observed++
			if o.Adverse {
				a.Adverse++
			}
			current[o.Activity] = true
			if len(a.Events) < 10 {
				a.Events = append(a.Events, o.ID)
			}
		} else if !at.Before(start) && at.Before(day) {
			a.History++
			a.Hours[at.Hour()]++
			days[at.Truncate(24*time.Hour)] = true
			key := at.Truncate(time.Hour)
			buckets[key]++
			a.Peak = max(a.Peak, buckets[key])
			activities[o.Activity] = true
			if o.Adverse {
				pastAdverse++
			}
		}
	}
	a.Days = len(days)
	a.Learning = a.Days < 3 || a.History < 5
	if a.Learning || a.Observed == 0 {
		return 0, a
	}
	score := 0
	add := func(label string, points int, why string) {
		a.Reasons = append(a.Reasons, riskReason{label, points, why})
		score += points
	}
	if a.Observed >= max(5, 3*a.Peak) {
		add("Activity surge", 40, fmt.Sprintf("%d events this hour versus a prior hourly peak of %d.", a.Observed, a.Peak))
	}
	if a.Hours[hour.UTC().Hour()] == 0 {
		add("Unusual hour", 20, fmt.Sprintf("No prior activity at %02d:00 UTC on %d observed days.", hour.UTC().Hour(), a.Days))
	}
	novel := 0
	for activity := range current {
		if !activities[activity] {
			novel++
		}
	}
	if novel > 0 {
		add("New activity", 10, fmt.Sprintf("%d class and activity combinations absent from the baseline.", novel))
	}
	if a.Adverse >= 3 && a.Adverse*5 >= a.Observed*3 && (a.Adverse*a.History-pastAdverse*a.Observed)*5 >= 2*a.History*a.Observed {
		label := "Failed actions"
		if kind == "device" {
			label = "High-severity findings"
		}
		add(label, 30, fmt.Sprintf("%d of %d now versus %d of %d in the baseline.", a.Adverse, a.Observed, pastAdverse, a.History))
	}
	return score, a
}

func behaviorObservations(ctx context.Context, tx pgx.Tx, tenant string, key behaviorKey, from, to time.Time) ([]observation, error) {
	query, args := observationQuery(tenant, key, from, to)
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return collectObservations(rows)
}

func observationQuery(tenant string, key behaviorKey, from, to time.Time) (string, []any) {
	query := `SELECT id::text,event_ms,NOT behavior_checked,
 (normalized->>'class_uid')||'/'||(normalized->>'activity_id'),`
	args := []any{tenant, key.Source, from.UnixMilli(), to.UnixMilli(), behaviorLimit + 1, key.Entity}
	where := ` FROM omnitrix.events WHERE tenant=$1 AND source=$2 AND processed_at IS NOT NULL
 AND event_ms >= $3 AND event_ms < $4 `
	if key.Kind == "device" {
		query += `normalized->'endpoint'->>'severity'='high'` + where + `
  AND normalized ? 'endpoint' AND lower(normalized->'endpoint'->>'provider_tenant_id')=$7
  AND (normalized->'endpoint'->'devices') @> jsonb_build_array(jsonb_build_object('id',$6::text))`
		args = append(args, key.Provider)
	} else {
		query += `normalized->>'status_id'='2'` + where + `
   AND entity_actor=$6 AND normalized->>'class_uid' IN ('3002','6003')`
	}
	return query + ` ORDER BY event_ms DESC,id DESC LIMIT $5`, args
}

func collectObservations(rows pgx.Rows) ([]observation, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (observation, error) {
		var o observation
		var ms int64
		err := row.Scan(&o.ID, &ms, &o.Pending, &o.Activity, &o.Adverse)
		o.At = time.UnixMilli(ms).UTC()
		return o, err
	})
}

const upsertBehavior = `INSERT INTO omnitrix.behavior_windows AS w
 (tenant,kind,source,provider,entity,hour_start,score,assessment,anchor)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
 ON CONFLICT (tenant,kind,source,provider,entity,hour_start) DO UPDATE SET
 score=excluded.score,assessment=excluded.assessment,anchor=excluded.anchor
 WHERE w.alert_id IS NULL AND w.assessment IS DISTINCT FROM excluded.assessment`

func saveBehavior(ctx context.Context, tx pgx.Tx, tenant string, key behaviorKey, hour time.Time, score int, a behaviorAssessment) error {
	// Preserve the explanation and supporting sample that caused an alert.
	var id string
	err := tx.QueryRow(ctx, upsertBehavior+` RETURNING id::text`,
		tenant, key.Kind, key.Source, key.Provider, key.Entity, hour, score, a, a.Events[0]).Scan(&id)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var alertID string
	title := "Unusual " + key.Kind + " behavior"
	err = tx.QueryRow(ctx, `INSERT INTO omnitrix.alerts(tenant,event_id,rule_id,rule_version,title,severity)
 VALUES($1,$2,$3,1,$4,'high') ON CONFLICT DO NOTHING RETURNING id::text`, tenant, a.Events[0], behaviorRuleID, title).Scan(&alertID)
	// Several device profiles can be backed by one multi-device finding.
	if err == pgx.ErrNoRows {
		err = tx.QueryRow(ctx, `SELECT id::text FROM omnitrix.alerts WHERE tenant=$1 AND event_id=$2 AND rule_id=$3 AND rule_version=1`, tenant, a.Events[0], behaviorRuleID).Scan(&alertID)
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE omnitrix.behavior_windows SET alert_id=$3 WHERE tenant=$1 AND id=$2`, tenant, id, alertID); err != nil {
		return err
	}
	if len(a.Events) > 1 {
		if _, err = tx.Exec(ctx, `INSERT INTO omnitrix.alert_sequence_events(tenant,alert_id,event_id)
   SELECT $1,$2,unnest($3::uuid[]) ON CONFLICT DO NOTHING`, tenant, alertID, a.Events[1:]); err != nil {
			return err
		}
	}
	return audit(ctx, tx, tenant, "system:ueba", "behavior.alert_created", alertID, map[string]any{"window": id, "score": score, "model": a.Version})
}

func (s server) evaluateBehavior(ctx context.Context, tenant string, now time.Time) (int, error) {
	count := 0
	now = now.UTC()
	oldest := now.Truncate(time.Hour).Add(-23 * time.Hour)
	from := oldest.Truncate(24*time.Hour).AddDate(0, 0, -28)
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var acquired bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,52))", tenant).Scan(&acquired); err != nil || !acquired {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text,source,entity_actor,normalized->'endpoint'
   FROM omnitrix.events WHERE tenant=$1 AND processed_at IS NOT NULL AND NOT behavior_checked
   AND (normalized ? 'endpoint' OR normalized->>'class_uid' IN ('3002','6003'))
   AND source <> 'onboarding-test' AND event_ms BETWEEN $2 AND $3
   ORDER BY event_ms,id LIMIT 128 FOR NO KEY UPDATE SKIP LOCKED`, tenant, from.UnixMilli(), now.UnixMilli())
		if err != nil {
			return err
		}
		defer rows.Close()
		var ids []string
		keys := map[behaviorKey]bool{}
		for rows.Next() {
			var id, source string
			var actor *string
			var endpoint *struct {
				Provider string `json:"provider_tenant_id"`
				Devices  []struct {
					ID string `json:"id"`
				} `json:"devices"`
			}
			if err := rows.Scan(&id, &source, &actor, &endpoint); err != nil {
				return err
			}
			ids = append(ids, id)
			if endpoint != nil {
				for _, d := range endpoint.Devices {
					if d.ID != "" {
						keys[behaviorKey{"device", source, strings.ToLower(endpoint.Provider), d.ID}] = true
					}
				}
			} else if actor != nil && strings.TrimSpace(*actor) != "" {
				keys[behaviorKey{"user", source, "", *actor}] = true
			}
			if len(keys) >= 64 {
				break
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil || len(ids) == 0 {
			return err
		}
		// Only the user projection is one-to-one. One observation scan may
		// already cover several pending records for the same actor. A device
		// finding may need other profiles, so only mark selected device rows.
		selected := make(map[string]bool, len(ids))
		for _, id := range ids {
			selected[id] = true
		}
		writes := &pgx.Batch{}
		// Pipeline indexed history reads. Consume one result at a time so
		// a full baseline for every actor is never retained in memory.
		reads := &pgx.Batch{}
		var alerts []func() error
		for key := range keys {
			query, args := observationQuery(tenant, key, from, now.Add(time.Millisecond))
			reads.Queue(query, args...).Query(func(rows pgx.Rows) error {
				obs, err := collectObservations(rows)
				if err != nil {
					return err
				}
				limited := len(obs) > behaviorLimit
				if limited {
					obs = obs[:behaviorLimit]
				}
				if key.Kind == "user" {
					for _, o := range obs {
						if o.Pending && len(ids) < 1024 && !selected[o.ID] {
							selected[o.ID] = true
							ids = append(ids, o.ID)
						}
					}
				}
				for _, hour := range affectedBehaviorHours(obs, oldest, limited) {
					score, a := scoreBehavior(key.Kind, hour, obs, limited)
					if score < behaviorThreshold {
						writes.Queue(upsertBehavior, tenant, key.Kind, key.Source, key.Provider, key.Entity, hour, score, a, a.Events[0])
						continue
					}
					// The connection must finish reading before issuing alert writes.
					alerts = append(alerts, func() error { return saveBehavior(ctx, tx, tenant, key, hour, score, a) })
				}
				return nil
			})
		}
		if reads.Len() > 0 {
			if err := tx.SendBatch(ctx, reads).Close(); err != nil {
				return err
			}
		}
		for _, save := range alerts {
			if err := save(); err != nil {
				return err
			}
		}
		writes.Queue(`UPDATE omnitrix.events SET behavior_checked=true WHERE tenant=$1 AND id=ANY($2::uuid[]) AND NOT behavior_checked`, tenant, ids)
		if err := tx.SendBatch(ctx, writes).Close(); err != nil {
			return err
		}
		count = len(ids)
		return nil
	})
	return count, err
}

func (s server) behaviorWorker(ctx context.Context) {
	for ctx.Err() == nil {
		delay := 2 * time.Second
		for _, tenant := range s.config.Tenants {
			if ctx.Err() != nil {
				return
			}
			task, cancel := context.WithTimeout(ctx, 10*time.Second)
			count, err := s.evaluateBehavior(task, tenant, time.Now())
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("behavior assessment failed", "tenant", tenant, "type", errorType(err))
			}
			if err == nil && count > 0 {
				delay = 0
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// The model uses only the assessed hour and complete earlier UTC days.
// Same-day arrivals cannot change other hours on that day. When the sample
// is capped, even a new record can displace baseline data for every hour.
func affectedBehaviorHours(obs []observation, oldest time.Time, limited bool) []time.Time {
	pending := make(map[time.Time]bool)
	var earliest time.Time
	for _, o := range obs {
		if o.Pending {
			pending[o.At.Truncate(time.Hour)] = true
			if earliest.IsZero() || o.At.Before(earliest) {
				earliest = o.At
			}
		}
	}
	var hours []time.Time
	var previous time.Time
	for _, o := range obs {
		hour := o.At.Truncate(time.Hour)
		if hour.Before(oldest) {
			break
		}
		if hour.Equal(previous) {
			continue
		}
		previous = hour
		if limited || pending[hour] || (!earliest.IsZero() && earliest.Before(hour.Truncate(24*time.Hour))) {
			hours = append(hours, hour)
		}
	}
	return hours
}
