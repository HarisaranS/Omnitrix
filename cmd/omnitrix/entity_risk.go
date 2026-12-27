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
	if !uuidPattern.MatchString(id) {
		problem(w, http.StatusBadRequest, "Invalid assessment ID.")
		return
	}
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
		// Only the strongest match from each category contributes to the score.
		rows, err := tx.Query(ctx, `WITH signals AS (
 SELECT a.id,a.event_id,a.created_at,a.severity,a.rule_id,c.id AS case_id,c.status
 FROM omnitrix.alerts a LEFT JOIN omnitrix.cases c ON c.tenant=a.tenant AND (c.alert_id=a.id OR c.id=a.triage_case_id)
 WHERE a.tenant=$1 AND a.event_id=ANY($2::uuid[]) AND c.status IS DISTINCT FROM 'benign'
 )
 SELECT DISTINCT ON (category) category,points,event_id::text,reference,reason
 FROM signals CROSS JOIN LATERAL (VALUES
   ('detection',CASE WHEN rule_id NOT IN ($3::uuid,$4::uuid) THEN
      CASE severity WHEN 'critical' THEN 20 WHEN 'high' THEN 15 WHEN 'medium' THEN 10 WHEN 'low' THEN 5 END END,
       id::text,severity||' severity alert'),
   ('case',CASE status WHEN 'confirmed' THEN 15 WHEN 'investigating' THEN 8 WHEN 'open' THEN 5 END,
       case_id::text,status||' case')
 ) AS ranked(category,points,reference,reason)
 WHERE points>0 ORDER BY category,points DESC,created_at DESC,id,reference`, p.Tenant, ids, behaviorRuleID, iocRuleID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var category, event, reference, reason string
			var points int
			if err := rows.Scan(&category, &points, &event, &reference, &reason); err != nil {
				return err
			}
			if category == "detection" {
				a.Points, a.Reason, a.Event, a.Alert = points, reason, event, reference
			} else {
				c.Points, c.Reason, c.Event, c.Case = points, reason, event, reference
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
