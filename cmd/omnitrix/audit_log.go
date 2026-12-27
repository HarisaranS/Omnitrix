package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Serve only public evidence metadata. Keep private audit details outside the
// application role, including when a user follows a cursor from another tenant.
func (s server) auditLog(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	actor, action := strings.TrimSpace(q.Get("actor")), strings.TrimSpace(q.Get("action"))
	days, err := strconv.Atoi(q.Get("days"))
	if !q.Has("days") {
		days, err = 7, nil
	}
	if err != nil || (days != 1 && days != 7 && days != 30) || len(actor) > 256 || len(action) > 128 || strings.IndexFunc(actor+action, unicode.IsControl) >= 0 {
		problem(w, 400, "Choose a 1, 7 or 30 day window and valid actor and action filters.")
		return
	}
	const limit = 25
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result := page[complianceAuditRow]{Items: []complianceAuditRow{}}
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT evidence_id::text,created_at,actor,action,resource
  FROM omnitrix.audit WHERE tenant=$1
    AND created_at >= statement_timestamp() - $2::int * interval '24 hours'
    AND ($3::text='' OR actor=$3) AND ($4::text='' OR action=$4)
    AND ($5::text='' OR (created_at,evidence_id) < (
        SELECT created_at,evidence_id FROM omnitrix.audit WHERE tenant=$1 AND evidence_id=nullif($5,'')::uuid))
  ORDER BY created_at DESC,audit.evidence_id DESC LIMIT $6`, p.Tenant, days, actor, action, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item complianceAuditRow
			if err := rows.Scan(&item.ID, &item.Time, &item.Actor, &item.Action, &item.Resource); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			result.Next = result.Items[limit-1].ID
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "compliance.audit_listed", "", map[string]any{"days": days, "filtered": actor != "" || action != "", "rows": len(result.Items)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}
