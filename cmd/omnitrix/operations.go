package main

import (
	"net/http"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

const sourcePageSize = 50

type sourceHealth struct {
	Source         string     `json:"source"`
	Status         string     `json:"status"`
	StaleMinutes   int        `json:"stale_after_minutes"`
	RunState       *string    `json:"run_state,omitempty"`
	ErrorCode      *string    `json:"error_code,omitempty"`
	Attempt        *int       `json:"attempt,omitempty"`
	ReportedAt     *time.Time `json:"reported_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastReceivedAt *time.Time `json:"last_received_at,omitempty"`
}

type operationsStatus struct {
	CheckedAt       time.Time      `json:"checked_at"`
	Pending         int            `json:"pending"`
	Capacity        int            `json:"capacity"`
	OldestPendingAt *time.Time     `json:"oldest_pending_at,omitempty"`
	Sources         []sourceHealth `json:"sources"`
	Next            string         `json:"next,omitempty"`
}

func (s server) operations(w http.ResponseWriter, r *http.Request, p session) {
	after := r.URL.Query().Get("after")
	if after != "" && !identifier.MatchString(after) {
		problem(w, http.StatusBadRequest, "Invalid source cursor.")
		return
	}
	policies := s.config.sources[p.Tenant]
	start := sort.Search(len(policies), func(i int) bool { return policies[i].Source > after })
	end := min(start+sourcePageSize, len(policies))
	result := operationsStatus{Capacity: backlogLimit, Sources: []sourceHealth{}}
	if end < len(policies) {
		result.Next = policies[end-1].Source
	}
	sources := make([]string, 0, end-start)
	for _, policy := range policies[start:end] {
		sources = append(sources, policy.Source)
	}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT transaction_timestamp(), count(*), min(received_at)
			FROM (SELECT received_at FROM omnitrix.events WHERE tenant=$1 AND processed_at IS NULL
				ORDER BY received_at,id LIMIT $2) AS pending`, p.Tenant, backlogLimit+1).
			Scan(&result.CheckedAt, &result.Pending, &result.OldestPendingAt)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT latest.received_at, health.state, health.error_code, health.attempt, health.reported_at, health.last_success_at
			FROM unnest($2::text[]) WITH ORDINALITY AS configured(source,pos)
			LEFT JOIN LATERAL (
				SELECT received_at FROM omnitrix.events WHERE tenant=$1 AND source=configured.source
				ORDER BY received_at DESC,id DESC LIMIT 1
			) AS latest ON true
			LEFT JOIN omnitrix.collector_health AS health ON health.tenant=$1 AND health.source=configured.source
			ORDER BY configured.pos`, p.Tenant, sources)
		if err != nil {
			return err
		}
		defer rows.Close()
		for i := start; rows.Next(); i++ {
			policy := policies[i]
			item := sourceHealth{Source: policy.Source, StaleMinutes: policy.StaleMinutes, Status: "waiting"}
			if err := rows.Scan(&item.LastReceivedAt, &item.RunState, &item.ErrorCode, &item.Attempt, &item.ReportedAt, &item.LastSuccessAt); err != nil {
				return err
			}
			if item.LastReceivedAt != nil {
				item.Status = "recent"
				if result.CheckedAt.Sub(*item.LastReceivedAt) >= time.Duration(item.StaleMinutes)*time.Minute {
					item.Status = "stale"
				}
			}
			result.Sources = append(result.Sources, item)
		}
		return rows.Err()
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}
