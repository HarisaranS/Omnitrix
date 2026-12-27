package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	if err != nil || (days != 1 && days != 7 && days != 30) || len(actor) > 256 || len(action) > 128 ||
		!utf8.ValidString(actor) || !utf8.ValidString(action) || strings.IndexFunc(actor+action, unicode.IsControl) >= 0 {
		problem(w, 400, "Choose a 1, 7 or 30 day window and valid actor and action filters.")
		return
	}
	limit := 25
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > 25 {
			problem(w, 400, "Choose between 1 and 25 audit records per page.")
			return
		}
	}
	now := time.Now().UTC()
	asOf := now
	if q.Has("at") {
		asOf, err = time.Parse(time.RFC3339Nano, q.Get("at"))
		if err != nil || asOf.After(now) {
			problem(w, 400, "Invalid audit snapshot time.")
			return
		}
	}
	query := `SELECT evidence_id::text,created_at,actor,action,resource
		FROM omnitrix.audit WHERE tenant=@tenant AND created_at>=@from AND created_at<=@to`
	args := pgx.NamedArgs{"tenant": p.Tenant, "from": asOf.Add(-time.Duration(days) * 24 * time.Hour), "to": asOf, "limit": limit + 1}
	if actor != "" {
		query += ` AND actor=@actor`
		args["actor"] = actor
	}
	if action != "" {
		query += ` AND action=@action`
		args["action"] = action
	}
	if after != "" {
		query += ` AND (created_at,evidence_id)<(SELECT created_at,evidence_id
			FROM omnitrix.audit WHERE tenant=@tenant AND evidence_id=@after)`
		args["after"] = after
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result := page[complianceAuditRow]{Items: []complianceAuditRow{}, AsOf: &asOf}
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query+` ORDER BY created_at DESC,evidence_id DESC LIMIT @limit`, args)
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
