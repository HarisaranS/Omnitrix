package main

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type caseNotification struct {
	ID        string     `json:"id"`
	CaseID    string     `json:"case_id"`
	Title     string     `json:"title"`
	Kind      string     `json:"kind"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

func bindNotificationSubject(ctx context.Context, tx pgx.Tx, subject string) error {
	_, err := tx.Exec(ctx, "SELECT set_config('omnitrix.notification_subject', $1, true)", subject)
	return err
}

func (s server) caseInbox(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	params := r.URL.Query()
	kind, state := params.Get("kind"), params.Get("state")
	if !slices.Contains([]string{"", "assigned", "handoff", "sla_breached"}, kind) ||
		!slices.Contains([]string{"", "unread"}, state) {
		problem(w, http.StatusBadRequest, "Invalid notification filter.")
		return
	}
	ctx := r.Context()
	result := page[caseNotification]{Items: []caseNotification{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := bindNotificationSubject(ctx, tx, p.Subject); err != nil {
			return err
		}
		// Bound the recipient page before joining case metadata.
		rows, err := tx.Query(ctx, `WITH inbox_page AS (
			SELECT tenant,id,case_id,kind,created_at,read_at
			FROM omnitrix.case_notifications
			WHERE tenant=$1 AND recipient=$2
			AND ($5='' OR kind=$5) AND (NOT $6::boolean OR read_at IS NULL)
			AND ($3='' OR (created_at,id)<(
				SELECT created_at,id FROM omnitrix.case_notifications WHERE tenant=$1 AND recipient=$2 AND id=nullif($3,'')::uuid))
			ORDER BY created_at DESC,id DESC LIMIT $4
		)
		SELECT n.id::text,n.case_id::text,a.title,n.kind,n.created_at,n.read_at
		FROM inbox_page n JOIN omnitrix.cases c ON (c.tenant,c.id)=(n.tenant,n.case_id)
		JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
		ORDER BY n.created_at DESC,n.id DESC`, p.Tenant, p.Subject, after, limit+1, kind, state == "unread")
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (caseNotification, error) {
			var n caseNotification
			err := row.Scan(&n.ID, &n.CaseID, &n.Title, &n.Kind, &n.CreatedAt, &n.ReadAt)
			return n, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.Next = result.Items[limit-1].ID
	}
	reply(w, http.StatusOK, result)
}

func (s server) readCaseNotification(w http.ResponseWriter, r *http.Request, p session) {
	var input struct{}
	if !readJSON(w, r, 256, &input) {
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := bindNotificationSubject(ctx, tx, p.Subject); err != nil {
			return err
		}
		var caseID string
		var readAt *time.Time
		err := tx.QueryRow(ctx, `SELECT case_id::text,read_at FROM omnitrix.case_notifications
			WHERE tenant=$1 AND recipient=$2 AND id=$3 FOR UPDATE`, p.Tenant, p.Subject, id).Scan(&caseID, &readAt)
		if err != nil || readAt != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.case_notifications SET read_at=statement_timestamp()
			WHERE tenant=$1 AND recipient=$2 AND id=$3`, p.Tenant, p.Subject, id); err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "case.notification_read", caseID, map[string]string{"notification_id": id})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, struct{}{})
}

func (s server) escalateCases(ctx context.Context, tenant string) error {
	return s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		// Initialize older active cases in bounded batches with the tenant's current policy.
		_, err := tx.Exec(ctx, `WITH legacy AS (
			SELECT id FROM omnitrix.cases WHERE tenant=$1 AND sla_deadline IS NULL AND status IN ('open','investigating')
			ORDER BY created_at,id LIMIT 64 FOR UPDATE SKIP LOCKED
		) UPDATE omnitrix.cases c SET sla_deadline=c.created_at + make_interval(mins => ($2::jsonb->>a.severity)::int)
		FROM legacy l,omnitrix.alerts a WHERE c.tenant=$1 AND c.id=l.id AND (a.tenant,a.id)=(c.tenant,c.alert_id)`, tenant, s.config.caseMinutes(tenant))
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH due AS (
			SELECT id FROM omnitrix.cases WHERE tenant=$1 AND status IN ('open','investigating')
			AND sla_escalated_at IS NULL AND sla_deadline<=statement_timestamp()
			ORDER BY sla_deadline,id LIMIT 64 FOR UPDATE SKIP LOCKED
		) UPDATE omnitrix.cases c SET sla_escalated_at=statement_timestamp()
		FROM due WHERE c.tenant=$1 AND c.id=due.id RETURNING c.id::text,c.assigned_to,c.sla_deadline`, tenant)
		if err != nil {
			return err
		}
		type overdue struct {
			id       string
			owner    *string
			deadline time.Time
		}
		cases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (overdue, error) {
			var item overdue
			err := row.Scan(&item.id, &item.owner, &item.deadline)
			return item, err
		})
		if err != nil {
			return err
		}
		if len(cases) == 0 {
			return nil
		}
		analysts, err := s.currentCaseAnalysts(ctx, tx, tenant)
		if err != nil {
			return err
		}
		for _, item := range cases {
			if slack := s.config.caseIntegrations[tenant].SlackWebhookFile; slack != "" {
				tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_deliveries (tenant,case_id,kind,destination)
					VALUES($1,$2,'slack',$3) ON CONFLICT (tenant,case_id,kind) DO NOTHING`, tenant, item.id, slack)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 0 {
					if err := audit(ctx, tx, tenant, "system:case-sla", "integration.slack_queued", item.id, map[string]any{}); err != nil {
						return err
					}
				}
			}
			recipients := s.config.casePolicies[tenant].Recipients
			if item.owner != nil && slices.Contains(analysts, *item.owner) && !slices.Contains(recipients, *item.owner) {
				recipients = append(slices.Clone(recipients), *item.owner)
			}
			if len(recipients) == 0 {
				recipients = analysts
			}
			if len(recipients) > 0 {
				if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_notifications (tenant,recipient,case_id,kind)
					SELECT $1,recipient,$2,'sla_breached' FROM unnest($3::text[]) AS recipient`, tenant, item.id, recipients); err != nil {
					return err
				}
			}
			if err := audit(ctx, tx, tenant, "system:case-sla", "case.sla_escalated", item.id,
				map[string]any{"sla_deadline": item.deadline, "recipients": len(recipients)}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s server) caseSLAWorker(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		for _, tenant := range s.config.Tenants {
			if ctx.Err() != nil {
				return
			}
			task, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.escalateCases(task, tenant)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("case SLA sweep failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s server) caseInboxUnread(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	var unread bool
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := bindNotificationSubject(ctx, tx, p.Subject); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.case_notifications
			WHERE tenant=$1 AND recipient=$2 AND read_at IS NULL)`, p.Tenant, p.Subject).Scan(&unread)
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"unread": unread})
}

func (s server) caseInboxSummary(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	var assigned, handoff, breached int64
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := bindNotificationSubject(ctx, tx, p.Subject); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE kind='assigned'),
			count(*) FILTER (WHERE kind='handoff'),
			count(*) FILTER (WHERE kind='sla_breached')
			FROM omnitrix.case_notifications
			WHERE tenant=$1 AND recipient=$2 AND read_at IS NULL`, p.Tenant, p.Subject).Scan(&assigned, &handoff, &breached)
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]int64{
		"total":        assigned + handoff + breached,
		"assigned":     assigned,
		"handoff":      handoff,
		"sla_breached": breached,
	})
}
