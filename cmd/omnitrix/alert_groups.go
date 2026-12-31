package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxGroupedAlerts = 50

var errAlertGroupChanged = errors.New("alert group changed or does not match")
var errMultipleAlertCases = errors.New("alerts belong to different cases")

func triageGroup(eventID, source, actor string, class int, received time.Time) string {
	if actor == "" {
		return eventID
	}
	// The source is a validated identifier. The actor is last so delimiters
	// in actor IDs cannot affect any of the other key fields.
	return fmt.Sprintf("%s:%d:%d:%s", source, class, received.Unix()/1800, actor)
}

func (s server) openCase(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		AlertIDs []string `json:"alert_ids"`
	}
	if !readJSON(w, r, 4096, &input) {
		return
	}
	anchor := r.PathValue("id")
	ids := []string{anchor}
	seen := map[string]bool{anchor: true}
	if len(input.AlertIDs) >= maxGroupedAlerts {
		problem(w, http.StatusBadRequest, "Choose at most 50 alerts.")
		return
	}
	if len(input.AlertIDs) != 0 && (!p.permits(eventsRead) || !p.permits(casesRead)) {
		problem(w, http.StatusForbidden, "Your membership does not permit grouping alert evidence.")
		return
	}
	for _, id := range input.AlertIDs {
		if !uuidPattern.MatchString(id) || seen[id] {
			problem(w, http.StatusBadRequest, "Provide distinct alert IDs.")
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}

	var item caseRow
	status := http.StatusOK
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// Serialize opening and grouping within a workspace so concurrent
		// attempts cannot open a separate case for an alert being attached.
		if err := lockCaseOpening(ctx, tx, p.Tenant); err != nil {
			return err
		}
		seed, caseID, unassigned, err := resolveAlertGroup(ctx, tx, p.Tenant, ids)
		if err != nil {
			return err
		}
		var policy caseSLASettings
		if caseID == "" {
			policy, err = s.effectiveCaseSLA(ctx, tx, p.Tenant)
			if err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `INSERT INTO omnitrix.cases (tenant, alert_id, sla_deadline)
				SELECT tenant,id,statement_timestamp()+make_interval(mins=>($3::jsonb->>severity)::int)
				FROM omnitrix.alerts WHERE tenant=$1 AND id=$2 RETURNING id::text`,
				p.Tenant, seed, policy.Minutes).Scan(&caseID)
			if err != nil {
				return err
			}
			status = http.StatusCreated
		}
		item, err = scanCase(tx.QueryRow(ctx, caseSelect+" WHERE c.tenant=$1 AND c.id=$2 FOR UPDATE OF c", p.Tenant, caseID))
		if err != nil {
			return err
		}
		if status == http.StatusCreated {
			if err := auditRead(ctx, tx, p, "case.opened", caseID, map[string]any{
				"alert_id": seed, "sla_deadline": item.SLADeadline, "sla_policy_revision": policy.Revision,
			}); err != nil {
				return err
			}
		}
		if err := attachGroupedAlerts(ctx, tx, p, item, unassigned); err != nil {
			return err
		}
		if status == http.StatusCreated {
			return s.triggerCase(ctx, tx, p.Tenant, item)
		}
		return nil
	})
	switch {
	case errors.Is(err, errAlertGroupChanged):
		problem(w, http.StatusConflict, "These alerts do not share a triage group. Refresh the queue.")
	case errors.Is(err, errMultipleAlertCases):
		problem(w, http.StatusConflict, "These alerts are already assigned to different cases.")
	case errors.Is(err, errEvidenceLimit):
		problem(w, http.StatusConflict, "This case reached the linked evidence limit.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, status, item)
	}
}

func lockCaseOpening(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,25))", tenant)
	return err
}

func resolveAlertGroup(ctx context.Context, tx pgx.Tx, tenant string, ids []string) (seed, caseID string, unassigned []string, err error) {
	rows, err := tx.Query(ctx, `SELECT a.id::text,coalesce(c.id,a.triage_case_id)::text,e.id::text,e.source,
		coalesce(e.normalized->>'actor',''),(e.normalized->>'class_uid')::bigint,e.received_at
		FROM omnitrix.alerts a JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id)
		LEFT JOIN omnitrix.cases c ON (c.tenant,c.alert_id)=(a.tenant,a.id)
		WHERE a.tenant=$1 AND a.id=ANY($2::uuid[])
		ORDER BY CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
			a.created_at DESC,a.id DESC`, tenant, ids)
	if err != nil {
		return "", "", nil, err
	}
	defer rows.Close()
	var key string
	var count int
	for rows.Next() {
		var id, eventID, source, actor string
		var existing *string
		var class int
		var received time.Time
		if err := rows.Scan(&id, &existing, &eventID, &source, &actor, &class, &received); err != nil {
			return "", "", nil, err
		}
		group := triageGroup(eventID, source, actor, class, received)
		if count == 0 {
			seed, key = id, group
		} else if group != key {
			return "", "", nil, errAlertGroupChanged
		}
		count++
		if existing == nil {
			unassigned = append(unassigned, id)
			continue
		}
		if caseID != "" && caseID != *existing {
			return "", "", nil, errMultipleAlertCases
		}
		caseID = *existing
	}
	if err := rows.Err(); err != nil {
		return "", "", nil, err
	}
	if count != len(ids) {
		return "", "", nil, pgx.ErrNoRows
	}
	return seed, caseID, unassigned, nil
}

func attachGroupedAlerts(ctx context.Context, tx pgx.Tx, p session, item caseRow, ids []string) error {
	secondary := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != item.AlertID {
			secondary = append(secondary, id)
		}
	}
	if len(secondary) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity (tenant,case_id,kind,actor,alert_id)
		SELECT $1,$2,'alert_linked',$3,id FROM unnest($4::uuid[]) AS input(id)
		ON CONFLICT (tenant,case_id,alert_id) WHERE alert_id IS NOT NULL DO NOTHING`,
		p.Tenant, item.ID, p.actor(), secondary); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.case_activity WHERE tenant=$1 AND case_id=$2
		AND (alert_id IS NOT NULL OR event_id IS NOT NULL)`, p.Tenant, item.ID).Scan(&count); err != nil {
		return err
	}
	if count > 200 {
		return errEvidenceLimit
	}
	if _, err := tx.Exec(ctx, `UPDATE omnitrix.alerts SET triage_case_id=$2 WHERE tenant=$1 AND id=ANY($3::uuid[])`,
		p.Tenant, item.ID, secondary); err != nil {
		return err
	}
	return auditRead(ctx, tx, p, "case.alert_group_linked", item.ID, map[string]any{"alert_ids": secondary})
}
