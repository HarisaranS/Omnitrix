package main

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type behaviorRow struct {
	ID         string             `json:"id"`
	Kind       string             `json:"kind"`
	Entity     string             `json:"entity"`
	Source     string             `json:"source"`
	Provider   string             `json:"provider,omitempty"`
	Hour       time.Time          `json:"hour"`
	Score      int                `json:"score"`
	Assessment behaviorAssessment `json:"assessment"`
	Alert      *string            `json:"alert_id,omitempty"`
	Case       *string            `json:"case_id,omitempty"`
	Evidence   []sequenceEvent    `json:"evidence"`
}

func (s server) behavior(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kind, state, entity, alert := q.Get("kind"), q.Get("state"), strings.TrimSpace(q.Get("entity")), q.Get("alert")
	if (kind != "" && kind != "user" && kind != "device") || (state != "" && state != "alerted" && state != "learning" && state != "watch") || len(entity) > 256 || strings.ContainsRune(entity, 0) || (alert != "" && !uuidPattern.MatchString(alert)) {
		problem(w, http.StatusBadRequest, "Invalid behavior filters.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	const limit = 25
	result := page[behaviorRow]{Items: []behaviorRow{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH ranked AS MATERIALIZED (
    SELECT * FROM omnitrix.behavior_windows b WHERE tenant=$1
    AND (($2='' AND hour_start >= date_trunc('hour',statement_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '23 hours')
       OR alert_id=nullif($2,'')::uuid)
    AND ($3='' OR kind=$3) AND ($4='' OR entity=$4)
    AND ($5='' OR ($5='alerted' AND alert_id IS NOT NULL) OR ($5='learning' AND assessment->>'learning'='true')
        OR ($5='watch' AND score>0 AND alert_id IS NULL))
    AND ($6='' OR (score,hour_start,id)<(SELECT score,hour_start,id FROM omnitrix.behavior_windows WHERE tenant=$1 AND id=nullif($6,'')::uuid))
    ORDER BY score DESC,hour_start DESC,id DESC LIMIT $7)
    SELECT b.id::text,b.kind,b.entity,b.source,b.provider,b.hour_start,b.score,b.assessment,
      b.alert_id::text,coalesce(c.id,a.triage_case_id)::text,
      coalesce((SELECT jsonb_agg(jsonb_build_object('id',e.id,'source_event_id',e.source_event_id,'source',e.source,'time',e.normalized->'time') ORDER BY x.n)
       FROM jsonb_array_elements_text(b.assessment->'events') WITH ORDINALITY x(id,n)
       JOIN omnitrix.events e ON e.tenant=b.tenant AND e.id=x.id::uuid),'[]'::jsonb)
    FROM ranked b LEFT JOIN omnitrix.alerts a ON (a.tenant,a.id)=(b.tenant,b.alert_id)
    LEFT JOIN omnitrix.cases c ON (c.tenant,c.alert_id)=(b.tenant,b.alert_id)
    ORDER BY b.score DESC,b.hour_start DESC,b.id DESC`, p.Tenant, alert, kind, entity, state, after, limit+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (behaviorRow, error) {
			var b behaviorRow
			err := row.Scan(&b.ID, &b.Kind, &b.Entity, &b.Source, &b.Provider, &b.Hour, &b.Score, &b.Assessment, &b.Alert, &b.Case, &b.Evidence)
			b.Hour = b.Hour.UTC()
			b.Assessment.Events = nil
			return b, err
		})
		if err != nil {
			return err
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			result.Next = result.Items[limit-1].ID
		}
		return auditRead(ctx, tx, p, "behavior.reviewed", alert, map[string]any{"kind": kind, "rows": len(result.Items)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}
