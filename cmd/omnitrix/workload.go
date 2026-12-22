package main

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type analystLoad struct {
	Owner   string `json:"owner"`
	Active  int64  `json:"active"`
	Due     int64  `json:"due_soon"`
	Overdue int64  `json:"overdue"`
}

type caseWorkload struct {
	Analysts   []analystLoad `json:"analysts"`
	OwnerCount int64         `json:"owner_count"`
	AsOf       time.Time     `json:"as_of"`
	Active     int64         `json:"active"`
	Mine       int64         `json:"mine"`
	Unassigned int64         `json:"unassigned"`
	Due        int64         `json:"due_soon"`
	Overdue    int64         `json:"overdue"`
}

func (s server) workload(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	result := caseWorkload{AsOf: time.Now().UTC()}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `WITH loads AS (
 SELECT assigned_to, count(*) AS active,
 count(*) FILTER (WHERE sla_deadline>$3 AND sla_deadline<=$4) AS due_soon,
 count(*) FILTER (WHERE sla_deadline<=$3) AS overdue
 FROM omnitrix.cases WHERE tenant=$1 AND status IN ('open','investigating')
 GROUP BY assigned_to
), busiest AS (
 SELECT assigned_to AS owner, active, due_soon, overdue FROM loads
 WHERE assigned_to IS NOT NULL ORDER BY active DESC, overdue DESC, assigned_to LIMIT 8
)
SELECT coalesce(sum(active),0)::bigint,
 coalesce(sum(active) FILTER (WHERE assigned_to=$2),0)::bigint,
 coalesce(sum(active) FILTER (WHERE assigned_to IS NULL),0)::bigint,
 coalesce(sum(due_soon),0)::bigint, coalesce(sum(overdue),0)::bigint, count(assigned_to),
 coalesce((SELECT jsonb_agg(b ORDER BY active DESC, overdue DESC, owner) FROM busiest b),'[]')
 FROM loads`,
			p.Tenant, p.Subject, result.AsOf, result.AsOf.Add(triageSoonWindow)).Scan(
			&result.Active, &result.Mine, &result.Unassigned, &result.Due, &result.Overdue, &result.OwnerCount, &result.Analysts)
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}
