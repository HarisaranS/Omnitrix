package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type riskFactor struct {
	Label  string `json:"label"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Reason string `json:"reason"`
	Event  string `json:"event,omitempty"`
	Alert  string `json:"alert,omitempty"`
	Case   string `json:"case,omitempty"`
}

type entityRiskProfile struct {
	Score   int          `json:"score"`
	From    time.Time    `json:"from"`
	Until   time.Time    `json:"until"`
	Events  int          `json:"events"`
	Limited bool         `json:"limited"`
	Factors []riskFactor `json:"factors"`
}

// Use only the strongest evidence per category. Repeated alerts or multiple
// feeds reporting the same indicator must not multiply an entity's score.
func (s server) entityRisk(w http.ResponseWriter, r *http.Request, p session) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := r.PathValue("id")
	var out entityRiskProfile
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var k behaviorKey
		var hour time.Time
		err := tx.QueryRow(ctx, `SELECT kind,source,provider,entity,hour_start FROM omnitrix.behavior_windows WHERE tenant=$1 AND id=$2`, p.Tenant, id).Scan(&k.Kind, &k.Source, &k.Provider, &k.Entity, &hour)
		if err != nil {
			return err
		}
		out.Until = hour.UTC().Add(time.Hour)
		out.From = out.Until.Add(-24 * time.Hour)
		samples, err := behaviorObservations(ctx, tx, p.Tenant, k, out.From, out.Until)
		if err != nil {
			return err
		}
		if len(samples) > behaviorLimit {
			samples = samples[:behaviorLimit]
			out.Limited = true
		}
		ids := make([]string, len(samples))
		for i, sample := range samples {
			ids[i] = sample.ID
		}
		out.Events = len(ids)
		var peak int
		b := riskFactor{Label: "Behavior", Max: 40}
		err = tx.QueryRow(ctx, `SELECT score,anchor::text FROM omnitrix.behavior_windows
 WHERE tenant=$1 AND kind=$2 AND source=$3 AND provider=$4 AND entity=$5 AND hour_start >= $6 AND hour_start < $7
 ORDER BY score DESC,hour_start DESC LIMIT 1`, p.Tenant, k.Kind, k.Source, k.Provider, k.Entity, out.From, out.Until).Scan(&peak, &b.Event)
		if err != nil {
			return err
		}
		b.Points = peak * 40 / 100
		b.Reason = fmt.Sprintf("Peak hourly behavior score %d/100", peak)
		a := riskFactor{Label: "Detection", Max: 20, Reason: "No independent alert"}
		c := riskFactor{Label: "Case history", Max: 15, Reason: "No active or confirmed case"}
		rows, err := tx.Query(ctx, `SELECT a.id::text,a.event_id::text,a.severity,a.rule_id::text,coalesce(c.id::text,''),coalesce(c.status,'')
 FROM omnitrix.alerts a LEFT JOIN omnitrix.cases c ON c.tenant=a.tenant AND (c.alert_id=a.id OR c.id=a.triage_case_id)
 WHERE a.tenant=$1 AND a.event_id=ANY($2::uuid[]) ORDER BY a.created_at DESC,a.id`, p.Tenant, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var alert, event, severity, rule, caseID, status string
			if err := rows.Scan(&alert, &event, &severity, &rule, &caseID, &status); err != nil {
				return err
			}
			if status == "benign" {
				continue
			}
			points := map[string]int{"critical": 20, "high": 15, "medium": 10, "low": 5}[severity]
			if rule != behaviorRuleID && rule != iocRuleID && points > a.Points {
				a.Points, a.Reason, a.Event, a.Alert = points, severity+" severity alert", event, alert
			}
			points = map[string]int{"confirmed": 15, "investigating": 8, "open": 5}[status]
			if points > c.Points {
				c.Points, c.Reason, c.Event, c.Case = points, status+" case", event, caseID
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		intel := riskFactor{Label: "Threat intelligence", Max: 15, Reason: "No indicator match"}
		var confidence int
		var kind, feed string
		err = tx.QueryRow(ctx, `SELECT event_id::text,confidence,kind,feed FROM omnitrix.event_ioc_matches WHERE tenant=$1 AND event_id=ANY($2::uuid[])
 ORDER BY confidence DESC,matched_at DESC,event_id,kind,feed,value LIMIT 1`, p.Tenant, ids).Scan(&intel.Event, &confidence, &kind, &feed)
		if err == nil {
			intel.Points = confidence * 15 / 100
			intel.Reason = fmt.Sprintf("%s · %s · %d%% confidence", feed, kind, confidence)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		asset := riskFactor{Label: "Asset impact", Max: 10, Reason: "No managed device linked to this identity"}
		if p.permits(assetsRead) {
			var owner, criticality, host string
			if k.Kind == "device" {
				err = tx.QueryRow(ctx, `SELECT a.owner_name,a.criticality,a.hostname FROM omnitrix.devices d JOIN omnitrix.assets a ON (a.tenant,a.id)=(d.tenant,d.asset_id)
 WHERE d.tenant=$1 AND d.source=$2 AND d.provider=$3 AND d.identity_key=$4`, p.Tenant, k.Source, k.Provider, "id:"+k.Entity).Scan(&owner, &criticality, &host)
			} else {
				err = tx.QueryRow(ctx, `SELECT a.owner_name,a.criticality,a.hostname,l.event_id::text FROM omnitrix.asset_events l
 JOIN omnitrix.assets a ON (a.tenant,a.id)=(l.tenant,l.asset_id)
 WHERE l.tenant=$1 AND l.event_id=ANY($2::uuid[])
 ORDER BY array_position(ARRAY['critical','high','medium','low'],a.criticality),a.id,l.event_id LIMIT 1`, p.Tenant, ids).Scan(&owner, &criticality, &host, &asset.Event)
			}
			if err == nil {
				asset.Points = map[string]int{"critical": 10, "high": 7, "medium": 4, "low": 1}[criticality]
				asset.Reason = host + " · " + criticality + " · " + owner
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		} else {
			asset.Reason = "Asset read permission required"
		}
		out.Factors = []riskFactor{b, a, intel, c, asset}
		for _, f := range out.Factors {
			out.Score += f.Points
		}
		return auditRead(ctx, tx, p, "entity_risk.reviewed", id, map[string]any{"score": out.Score, "events": out.Events, "limited": out.Limited, "version": 1})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, out)
}
