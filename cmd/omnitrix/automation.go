package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type caseTrigger struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	Playbook  string `json:"playbook_id"`
	Title     string `json:"title"`
	Requester string `json:"requester"`
}

func (s server) automationTriggers(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	var input struct {
		Severity string `json:"severity"`
		Playbook string `json:"playbook_id"`
		Remove   string `json:"remove"`
	}
	if r.Method == http.MethodPost {
		if !readJSON(w, r, 1024, &input) {
			return
		}
		if !slices.Contains([]string{"low", "medium", "high", "critical"}, input.Severity) ||
			!(input.Remove == "" && uuidPattern.MatchString(input.Playbook) || input.Playbook == "" && uuidPattern.MatchString(input.Remove)) {
			problem(w, 400, "Choose a severity and a playbook or trigger to remove.")
			return
		}
	}
	var items []caseTrigger
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if r.Method == http.MethodPost {
			var id string
			action := "response.trigger_enabled"
			var err error
			if input.Remove != "" {
				action = "response.trigger_removed"
				err = tx.QueryRow(ctx, `DELETE FROM omnitrix.response_triggers WHERE tenant=$1 AND severity=$2 AND id=$3 RETURNING id::text,playbook_id::text`, p.Tenant, input.Severity, input.Remove).Scan(&id, &input.Playbook)
			} else {
				err = tx.QueryRow(ctx, `INSERT INTO omnitrix.response_triggers(tenant,severity,playbook_id,requester)
     SELECT tenant,$2,id,$4 FROM omnitrix.authored_playbooks WHERE tenant=$1 AND id=$3 AND action='sequence'
     AND EXISTS(SELECT FROM jsonb_array_elements(steps) step WHERE coalesce(step->>'case_status','open')='open' AND coalesce(step->>'severity',$2)=$2)
     ON CONFLICT DO NOTHING RETURNING id::text`, p.Tenant, input.Severity, input.Playbook, p.Subject).Scan(&id)
			}
			if err != nil {
				return err
			}
			if err = audit(ctx, tx, p.Tenant, p.actor(), action, id, map[string]string{"severity": input.Severity, "playbook_id": input.Playbook}); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT t.id::text,t.severity,t.playbook_id::text,b.title,t.requester FROM omnitrix.response_triggers t
   JOIN omnitrix.authored_playbooks b ON (b.tenant,b.id)=(t.tenant,t.playbook_id) WHERE t.tenant=$1 ORDER BY t.severity`, p.Tenant)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[caseTrigger])
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		problem(w, 409, "Refresh triggers. Each severity allows one playbook with a matching open-case step.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, 200, items)
}

func evaluateSteps(steps []playbookStep, status, severity string) []playbookStepPreview {
	result := []playbookStepPreview{}
	for _, step := range steps {
		result = append(result, playbookStepPreview{playbookStep: step, Matches: (step.Status == "" || step.Status == status) && (step.Severity == "" || step.Severity == severity)})
	}
	return result
}

// Only invoked inside the transaction that creates a case. A retry reuses the
// existing case, and no automatic path can transition a request to active.
func (s server) triggerCase(ctx context.Context, tx pgx.Tx, tenant string, item caseRow) error {
	var owner, trigger string
	var b authoredPlaybook
	err := tx.QueryRow(ctx, `SELECT t.requester,t.id::text,b.id::text,b.title,b.duration_minutes,b.steps
 FROM omnitrix.response_triggers t JOIN omnitrix.authored_playbooks b ON (b.tenant,b.id)=(t.tenant,t.playbook_id)
 WHERE t.tenant=$1 AND t.severity=$2`, tenant, item.Severity).Scan(&owner, &trigger, &b.ID, &b.Title, &b.Minutes, &b.Steps)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	steps := evaluateSteps(b.Steps, item.Status, item.Severity)
	if !s.config.access(owner, tenant, time.Now()).permits(responseRequest) || !slices.ContainsFunc(steps, func(v playbookStepPreview) bool { return v.Matches }) {
		return audit(ctx, tx, tenant, "system:automation", "response.trigger_skipped", trigger, map[string]string{"case_id": item.ID})
	}
	run, err := scanResponse(tx.QueryRow(ctx, `INSERT INTO omnitrix.responses
 (tenant,case_id,playbook,version,case_revision,duration_minutes,requester,authored_playbook_id,authored_title,step_preview,state,reason)
 VALUES($1,$2,'sequence',$3,$4,$5,$6,$7,$8,$9,'pending',$10) RETURNING `+responseFields,
		tenant, item.ID, responseVersion, item.Revision, b.Minutes, owner, b.ID, b.Title, steps, "Case opened · "+item.Severity+" severity · trigger "+trigger))
	if err != nil {
		return err
	}
	return logResponse(ctx, tx, tenant, "system:automation", "requested", item.ID, run)
}

type workspaceRun struct {
	responseRun
	CaseID  string    `json:"case_id"`
	Title   string    `json:"case_title"`
	Created time.Time `json:"created_at"`
}

const automationPageSize = 20

func (s server) automationHistory(w http.ResponseWriter, r *http.Request, p session) {
	if !p.permits(responseRequest) && !p.permits(responseReview) {
		problem(w, 403, "Response access required.")
		return
	}
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	if !slices.Contains([]string{"", "pending", "active", "rolled_back", "expired", "failed", "rejected"}, state) {
		problem(w, 400, "Invalid run state.")
		return
	}
	var result page[workspaceRun]
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		query := `SELECT ` + responseFields + `,case_id::text,created_at,
 (SELECT a.title FROM omnitrix.cases c JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id) WHERE c.tenant=$1 AND c.id=r.case_id)
 FROM omnitrix.responses r WHERE tenant=$1 AND parent_run IS NULL AND reason<>''`
		args := []any{p.Tenant, automationPageSize + 1, after}
		if after != "" {
			query += ` AND (created_at,id)<(SELECT created_at,id FROM omnitrix.responses WHERE tenant=$1 AND id=$3)`
		} else {
			args = args[:2]
		}
		if state != "" {
			args = append(args, state)
			query += ` AND state=$` + strconv.Itoa(len(args))
		}
		if state == "pending" {
			query += ` AND approval_deadline>statement_timestamp()`
		}
		rows, err := tx.Query(ctx, query+` ORDER BY created_at DESC,id DESC LIMIT $2`, args...)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (workspaceRun, error) {
			var v workspaceRun
			var err error
			v.responseRun, err = scanResponse(row, &v.CaseID, &v.Created, &v.Title)
			return v, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > automationPageSize {
		result.Next = result.Items[automationPageSize-1].ID
		result.Items = result.Items[:automationPageSize]
	}
	reply(w, 200, result)
}
