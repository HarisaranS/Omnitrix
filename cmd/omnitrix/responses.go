package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const responseVersion = 1
const recoveryBranchResponseVersion = 2

func supportedResponseVersion(version int) bool {
	return version == responseVersion || version == recoveryBranchResponseVersion
}

type responsePlan struct {
	Playbook   string `json:"playbook"`
	AuthoredID string `json:"authored_playbook_id,omitempty"`
	Version    int    `json:"version"`
	Revision   int    `json:"case_revision"`
	Minutes    int    `json:"duration_minutes"`
	Wait       int    `json:"wait_seconds,omitempty"`
}

type responseRun struct {
	ID            string `json:"id"`
	AuthoredTitle string `json:"authored_title,omitempty"`
	responsePlan
	Steps     []playbookStepPreview `json:"steps,omitempty"`
	Reason    string                `json:"reason"`
	State     string                `json:"state"`
	Requester string                `json:"requester"`
	Reviewer  *string               `json:"reviewer,omitempty"`
	Deadline  time.Time             `json:"approval_deadline"`
	Until     *time.Time            `json:"active_until,omitempty"`
	QueuedAt  *time.Time            `json:"queued_at,omitempty"`
	ResumeAt  *time.Time            `json:"resume_at,omitempty"`
	Failure   string                `json:"failure_code,omitempty"`
}

const responseFields = `id::text,playbook,version,case_revision,duration_minutes,
	reason,state,requester,reviewer,approval_deadline,active_until,coalesce(authored_playbook_id::text,''),authored_title,step_preview,queued_at,failure_code,wait_seconds,resume_at`

func scanResponse(row pgx.Row, extra ...any) (responseRun, error) {
	var run responseRun
	targets := []any{&run.ID, &run.Playbook, &run.Version, &run.Revision, &run.Minutes,
		&run.Reason, &run.State, &run.Requester, &run.Reviewer, &run.Deadline, &run.Until, &run.AuthoredID, &run.AuthoredTitle, &run.Steps, &run.QueuedAt, &run.Failure, &run.Wait, &run.ResumeAt}
	err := row.Scan(append(targets, extra...)...)
	return run, err
}

func responseEffect(name string) string {
	switch name {
	case "hold_disposition":
		return "Prevent changes to the case disposition and notes until rollback or expiry."
	case "priority_review":
		return "Mark the case for priority review until rollback or expiry."
	case "handoff_review":
		return "Flag the case for handoff review until rollback or expiry."
	default:
		return ""
	}
}

var (
	errResponseState      = errors.New("response is unavailable for this case or decision")
	errResponseSelfReview = errors.New("the requester cannot review their own response")
	errResponseRequester  = errors.New("the requester no longer has response access in this workspace")
)

func responseError(w http.ResponseWriter, err error) {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, errResponseSelfReview), errors.Is(err, errResponseRequester):
		problem(w, http.StatusForbidden, err.Error())
	case errors.Is(err, errRevision):
		problem(w, http.StatusConflict, "The case changed. Run a new preview.")
	case errors.Is(err, errResponseState), errors.As(err, &pgErr) && (pgErr.ConstraintName == "case_response_inflight" || pgErr.ConstraintName == "case_sequence_inflight"):
		problem(w, http.StatusConflict, "The playbook already has an open run, or this decision is no longer available.")
	default:
		dbError(w, err)
	}
}

func lockResponseCase(ctx context.Context, tx pgx.Tx, p session, id string) (int, error) {
	var revision int
	err := tx.QueryRow(ctx, `SELECT revision FROM omnitrix.cases WHERE tenant=$1 AND id=$2 FOR UPDATE`, p.Tenant, id).Scan(&revision)
	return revision, err
}

func (s server) previewResponse(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Playbook   string `json:"playbook"`
		AuthoredID string `json:"authored_playbook_id"`
		Minutes    int    `json:"duration_minutes"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if (input.AuthoredID == "" && (responseEffect(input.Playbook) == "" || input.Minutes < 1 || input.Minutes > 60)) ||
		(input.AuthoredID != "" && (!uuidPattern.MatchString(input.AuthoredID) || input.Playbook != "" || input.Minutes != 0)) {
		problem(w, http.StatusBadRequest, "Choose a supported playbook and a duration from 1 to 60 minutes.")
		return
	}
	plan := responsePlan{Playbook: input.Playbook, AuthoredID: input.AuthoredID, Version: responseVersion, Minutes: input.Minutes}
	id, ctx := r.PathValue("id"), r.Context()
	var previewID, title string
	steps := []playbookStepPreview{}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var caseStatus, severity string
		if err := tx.QueryRow(ctx, `SELECT c.revision,c.status,a.severity FROM omnitrix.cases c
			JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
			WHERE c.tenant=$1 AND c.id=$2`, p.Tenant, id).Scan(&plan.Revision, &caseStatus, &severity); err != nil {
			return err
		}
		if plan.AuthoredID != "" {
			var definition []playbookStep
			if err := tx.QueryRow(ctx, `SELECT title,action,duration_minutes,steps,wait_seconds FROM omnitrix.authored_playbooks
				WHERE tenant=$1 AND id=$2`, p.Tenant, plan.AuthoredID).Scan(&title, &plan.Playbook, &plan.Minutes, &definition, &plan.Wait); err != nil {
				return err
			}
			steps = evaluateSteps(definition, caseStatus, severity)
			plan.Version = versionForSteps(steps)
		}
		run, err := scanResponse(tx.QueryRow(ctx, `INSERT INTO omnitrix.responses
            (tenant,case_id,playbook,version,case_revision,duration_minutes,requester,authored_playbook_id,authored_title,step_preview,wait_seconds)
            VALUES($1,$2,$3,$4,$5,$6,$7,nullif($8,'')::uuid,$9,$10,$11) RETURNING `+responseFields,
			p.Tenant, id, plan.Playbook, plan.Version, plan.Revision, plan.Minutes, p.Subject, plan.AuthoredID, title, steps, plan.Wait))
		if err != nil {
			return err
		}
		previewID = run.ID
		return logResponse(ctx, tx, p.Tenant, p.actor(), "previewed", id, run)
	})
	if err != nil {
		responseError(w, err)
		return
	}
	reply(w, http.StatusOK, struct {
		responsePlan
		ID     string                `json:"id"`
		Effect string                `json:"effect"`
		Steps  []playbookStepPreview `json:"steps,omitempty"`
	}{plan, previewID, responseEffect(plan.Playbook), steps})
}

func (s server) requestResponse(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		responsePlan
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, 8192, &input) {
		return
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if !uuidPattern.MatchString(input.ID) || (responseEffect(input.Playbook) == "" && input.Playbook != "sequence") || !supportedResponseVersion(input.Version) ||
		input.Revision < 1 || input.Minutes < 1 || input.Minutes > 60 || len([]rune(input.Reason)) < 1 ||
		len([]rune(input.Reason)) > 500 || strings.ContainsRune(input.Reason, 0) {
		problem(w, http.StatusBadRequest, "Provide a valid response plan, request ID and reason.")
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	var run responseRun
	status := http.StatusOK
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		revision, err := lockResponseCase(ctx, tx, p, id)
		if err != nil {
			return err
		}
		run, err = scanResponse(tx.QueryRow(ctx, `SELECT `+responseFields+` FROM omnitrix.responses
            WHERE tenant=$1 AND id=$2 AND case_id=$3 AND parent_run IS NULL FOR UPDATE`, p.Tenant, input.ID, id))
		if err != nil {
			return err
		}
		if run.Requester != p.Subject || run.responsePlan != input.responsePlan || !canSubmitSequence(run) {
			return errResponseState
		}
		if run.State != "previewed" {
			if run.Reason == input.Reason {
				return nil
			}
			return errResponseState
		}
		if revision != input.Revision {
			return errRevision
		}
		run, err = scanResponse(tx.QueryRow(ctx, `UPDATE omnitrix.responses
            SET state='pending',reason=$3,approval_deadline=clock_timestamp()+interval '15 minutes'
            WHERE tenant=$1 AND id=$2 AND approval_deadline>clock_timestamp()
            RETURNING `+responseFields, p.Tenant, run.ID, input.Reason))
		if errors.Is(err, pgx.ErrNoRows) {
			return errResponseState
		}
		if err != nil {
			return err
		}
		status = http.StatusCreated
		return logResponse(ctx, tx, p.Tenant, p.actor(), "requested", id, run)
	})
	if err != nil {
		responseError(w, err)
		return
	}
	reply(w, status, run)
}

func logResponse(ctx context.Context, tx pgx.Tx, tenant, actor, action, caseID string, run responseRun) error {
	return audit(ctx, tx, tenant, actor, "response."+action, run.ID, map[string]any{
		"case_id": caseID, "plan": run.responsePlan, "state": run.State, "active_until": run.Until, "authored_title": run.AuthoredTitle, "steps": run.Steps,
		"queued_at": run.QueuedAt, "resume_at": run.ResumeAt, "failure_code": run.Failure,
	})
}

func (s server) responses(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	items := []responseRun{}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.cases WHERE tenant=$1 AND id=$2)`, p.Tenant, id).Scan(&found); err != nil {
			return err
		}
		if !found {
			return pgx.ErrNoRows
		}
		rows, err := tx.Query(ctx, `SELECT `+responseFields+` FROM omnitrix.responses WHERE tenant=$1 AND case_id=$2 AND reason<>'' AND parent_run IS NULL
			ORDER BY (state IN ('pending','queued','waiting','active')) DESC,created_at DESC,id DESC LIMIT 50`, p.Tenant, id)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (responseRun, error) { return scanResponse(row) })
		return err
	})
	if err != nil {
		responseError(w, err)
		return
	}
	reply(w, http.StatusOK, items)
}

func (s server) decideResponse(w http.ResponseWriter, r *http.Request, p session) {
	id, runID, decision, ctx := r.PathValue("id"), r.PathValue("run"), r.PathValue("decision"), r.Context()
	if !uuidPattern.MatchString(runID) || (decision != "approve" && decision != "reject" && decision != "rollback") {
		problem(w, http.StatusNotFound, "Unknown response decision.")
		return
	}
	var ignored struct{}
	if !readJSON(w, r, 1024, &ignored) {
		return
	}
	var run responseRun
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		revision, err := lockResponseCase(ctx, tx, p, id)
		if err != nil {
			return err
		}
		run, err = scanResponse(tx.QueryRow(ctx, `SELECT `+responseFields+` FROM omnitrix.responses
			WHERE tenant=$1 AND id=$2 AND case_id=$3 AND parent_run IS NULL FOR UPDATE`, p.Tenant, runID, id))
		if err != nil {
			return err
		}
		var next, action string
		switch decision {
		case "approve", "reject":
			if run.Requester == p.Subject {
				return errResponseSelfReview
			}
			if run.Reviewer != nil && *run.Reviewer == p.Subject &&
				((decision == "approve" && (run.State == "queued" || run.State == "waiting" || run.State == "active" || run.State == "failed")) || (decision == "reject" && run.State == "rejected")) {
				return nil
			}
			if run.State != "pending" || !run.Deadline.After(time.Now()) {
				return errResponseState
			}
			next, action = "rejected", "rejected"
			if decision == "approve" {
				if !s.config.access(run.Requester, p.Tenant, time.Now()).permits(responseRequest) {
					return errResponseRequester
				}
				if revision != run.Revision || !supportedResponseVersion(run.Version) {
					return errRevision
				}
				next, action = "active", "executed"
				if run.Playbook == "sequence" {
					next, action = "queued", "queued"
					if run.Wait > 0 {
						next, action = "waiting", "waiting"
					}
				}
			}
		case "rollback":
			if run.State == "rolled_back" || run.State == "cancelled" {
				return nil
			}
			if run.State == "waiting" && run.Until == nil {
				next, action = "cancelled", "cancelled"
				finishCaseSteps(run.Steps)
				break
			}
			if run.State != "active" && run.State != "waiting" {
				return errResponseState
			}
			next, action = "rolled_back", "rolled_back"
			if run.Playbook == "sequence" {
				if err := rollbackCaseSteps(ctx, tx, p.Tenant, run); err != nil {
					return err
				}
				finishCaseSteps(run.Steps)
			}
		}
		reviewer := run.Reviewer
		if decision != "rollback" {
			reviewer = &p.Subject
		}
		run, err = scanResponse(tx.QueryRow(ctx, `UPDATE omnitrix.responses SET state=$3, reviewer=$4,step_preview=$5,
			queued_at=CASE WHEN $3 IN ('queued','waiting') THEN statement_timestamp() ELSE queued_at END,
resume_at=CASE WHEN $3='waiting' THEN statement_timestamp()+wait_seconds*interval '1 second' ELSE resume_at END,
			active_until=CASE WHEN $3='active' THEN clock_timestamp()+duration_minutes*interval '1 minute' ELSE active_until END
			WHERE tenant=$1 AND id=$2 AND (state<>'pending' OR approval_deadline>statement_timestamp())
			RETURNING `+responseFields, p.Tenant, runID, next, reviewer, run.Steps))
		if errors.Is(err, pgx.ErrNoRows) {
			return errResponseState
		}
		if err != nil {
			return err
		}
		if decision == "approve" {
			if err := logResponse(ctx, tx, p.Tenant, p.actor(), "approved", id, run); err != nil {
				return err
			}
		}
		return logResponse(ctx, tx, p.Tenant, p.actor(), action, id, run)
	})
	if err != nil {
		responseError(w, err)
		return
	}
	reply(w, http.StatusOK, run)
}

func (s store) expireResponses(ctx context.Context, tenant string) error {
	return s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH due AS (
			SELECT id FROM omnitrix.responses WHERE tenant=$1 AND
			((state IN ('previewed','pending') AND approval_deadline<=clock_timestamp()) OR (state='active' AND active_until<=clock_timestamp()))
			LIMIT 100 FOR UPDATE SKIP LOCKED
		) UPDATE omnitrix.responses SET state=CASE WHEN state='active' THEN 'rolled_back' ELSE 'expired' END
		WHERE tenant=$1 AND id IN (SELECT id FROM due)
		RETURNING id::text,case_id::text,state`, tenant)
		if err != nil {
			return err
		}
		type expired struct{ id, caseID, state string }
		expirations, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (expired, error) {
			var e expired
			err := row.Scan(&e.id, &e.caseID, &e.state)
			return e, err
		})
		if err != nil {
			return err
		}
		for _, e := range expirations {
			if err := audit(ctx, tx, tenant, "system:response-expiry", "response."+e.state, e.id, map[string]string{"case_id": e.caseID, "cause": "ttl"}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s server) responseWorker(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		for _, tenant := range s.config.Tenants {
			if ctx.Err() != nil {
				return
			}
			task, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.db.expireResponses(task, tenant)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("response expiry failed", "tenant", tenant, "type", errorType(err))
			}
			task, cancel = context.WithTimeout(ctx, 5*time.Second)
			for range 16 {
				processed, err := s.executeQueuedResponse(task, tenant)
				if err != nil && ctx.Err() == nil {
					slog.Error("response execution failed", "tenant", tenant, "type", errorType(err))
				}
				if err != nil || !processed {
					break
				}
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
