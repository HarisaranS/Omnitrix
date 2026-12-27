package main

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

const observationsPerBucket = 500

type performanceBucket struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Events   int       `json:"events"`
	Limited  bool      `json:"limited"`
	Pending  int       `json:"pending"`
	Ahead    int       `json:"ahead"`
	Replayed int       `json:"replayed"`
	Alerts   int       `json:"alerts"`
	Ingest   *float64  `json:"ingest_seconds"`
	Process  *float64  `json:"process_seconds"`
	Alert    *float64  `json:"alert_seconds"`
}

type pipelineReport struct {
	Buckets []performanceBucket `json:"buckets"`
	Target  int                 `json:"target_seconds"`
	Limit   int                 `json:"limit"`
}

// Limit each time slice independently so bursts cannot consume the entire
// sample. Keep the source predicate static to use the matching receipt index.
func pipelineQuery(filtered bool) string {
	source := ""
	if filtered {
		source = " AND source=$5"
	}
	return `WITH periods AS (
 SELECT statement_timestamp()-i*($2::int*interval '1 hour') AS lo,
 statement_timestamp()-(i-1)*($2::int*interval '1 hour') AS hi
 FROM generate_series(1,$3::int) i)
 SELECT lo,hi, count(*) FILTER(WHERE sample.n <= $4), count(*)>$4,
 count(*) FILTER(WHERE sample.n <= $4 AND processed_at IS NULL),
 count(*) FILTER(WHERE sample.n <= $4 AND lag < 0 AND NOT was_replayed),
 count(*) FILTER(WHERE sample.n <= $4 AND was_replayed),
 count(first_alert) FILTER(WHERE sample.n <= $4),
 percentile_cont(0.95) WITHIN GROUP (ORDER BY lag) FILTER(WHERE sample.n <= $4 AND lag>=0 AND NOT was_replayed),
 percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM processed_at-received_at)::float8) FILTER(WHERE sample.n <= $4 AND processed_at>=received_at),
 percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM first_alert-received_at)::float8) FILTER(WHERE sample.n <= $4 AND first_alert>=received_at)
 FROM periods LEFT JOIN LATERAL (
 SELECT row_number() OVER (ORDER BY received_at DESC,id DESC) n, id, received_at, processed_at,was_replayed,
 extract(epoch FROM received_at)::float8-(normalized->>'time')::float8/1000 AS lag
 FROM omnitrix.events WHERE tenant=$1 AND received_at>=lo AND received_at<hi` + source + `
 ORDER BY received_at DESC,id DESC LIMIT ($4::int+1)
 ) sample ON true
 LEFT JOIN LATERAL (
 SELECT min(created_at) AS first_alert FROM omnitrix.alerts
 WHERE sample.n<=$4 AND tenant=$1 AND event_id=sample.id AND severity IN ('high','critical')
 ) findings ON true GROUP BY lo,hi ORDER BY lo`
}

func (s server) pipelinePerformance(w http.ResponseWriter, r *http.Request, p session) {
	q := r.URL.Query()
	source := q.Get("source")
	hours, periods := 1, 24
	if q.Get("range") == "7d" {
		hours, periods = 24, 7
	} else if q.Get("range") != "" && q.Get("range") != "24h" {
		problem(w, 400, "Choose 24h or 7d.")
		return
	}
	if source != "" && !identifier.MatchString(source) {
		problem(w, 400, "Invalid source.")
		return
	}
	args := []any{p.Tenant, hours, periods, observationsPerBucket}
	if source != "" {
		args = append(args, source)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result := pipelineReport{Target: s.alertTarget(), Limit: observationsPerBucket}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, pipelineQuery(source != ""), args...)
		if err != nil {
			return err
		}
		result.Buckets, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (performanceBucket, error) {
			var b performanceBucket
			err := row.Scan(&b.Start, &b.End, &b.Events, &b.Limited, &b.Pending, &b.Ahead, &b.Replayed, &b.Alerts, &b.Ingest, &b.Process, &b.Alert)
			b.Start, b.End = b.Start.UTC(), b.End.UTC()
			return b, err
		})
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "operations.performance", "", map[string]any{"hours": hours * periods, "source": source})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}

func (s server) alertTarget() int {
	if s.config.AlertTargetSeconds > 0 {
		return s.config.AlertTargetSeconds
	}
	return 60
}
