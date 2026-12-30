package main

import (
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type authoredPlaybook struct {
	ID      string         `json:"id"`
	Title   string         `json:"title"`
	Action  string         `json:"action"`
	Minutes int            `json:"duration_minutes"`
	Steps   []playbookStep `json:"steps,omitempty"`
	Wait    int            `json:"wait_seconds,omitempty"`
}

func (s server) listPlaybooks(w http.ResponseWriter, r *http.Request, p session) {
	items := []authoredPlaybook{}
	err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id::text,title,action,duration_minutes,steps,wait_seconds
			FROM omnitrix.authored_playbooks WHERE tenant=$1 ORDER BY lower(title),id`, p.Tenant)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[authoredPlaybook])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, items)
}

var (
	errPlaybookCapacity = errors.New("workspace playbook capacity reached")
	errPlaybookSteps    = errors.New("invalid playbook steps")
	errSubWorkflow      = errors.New("sub-workflow unavailable")
	errSubWorkflowCycle = errors.New("sub-workflow cycle")
	errSubWorkflowDepth = errors.New("sub-workflow nesting limit exceeded")
)

func (s server) createPlaybook(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Title   string         `json:"title"`
		Action  string         `json:"action"`
		Minutes int            `json:"duration_minutes"`
		Steps   []playbookStep `json:"steps"`
		Wait    int            `json:"wait_seconds"`
	}
	if !readJSON(w, r, 2048, &input) {
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	if input.Wait < 0 || input.Wait > 3600 || (input.Wait > 0 && input.Steps == nil) {
		problem(w, http.StatusBadRequest, "Set a workflow wait of 1 to 3600 seconds, or remove the Wait node.")
		return
	}
	if input.Title == "" || utf8.RuneCountInString(input.Title) > 100 || strings.ContainsFunc(input.Title, unicode.IsControl) {
		problem(w, http.StatusBadRequest, "Enter a valid playbook name.")
		return
	}
	if input.Steps == nil {
		if responseEffect(input.Action) == "" || input.Minutes < 1 || input.Minutes > 60 {
			problem(w, http.StatusBadRequest, "Choose a supported action and duration from 1 to 60 minutes.")
			return
		}
		input.Steps = []playbookStep{}
	} else {
		if input.Action != "" || input.Minutes != 0 || len(input.Steps) < 1 || len(input.Steps) > 16 {
			problem(w, http.StatusBadRequest, "Provide between 1 and 16 workflow steps.")
			return
		}
		input.Action = "sequence"
	}
	for _, step := range input.Steps {
		if step.SubWorkflow != nil || (step.Action == "sub_workflow" && !uuidPattern.MatchString(step.SubWorkflowID)) ||
			(step.Action != "sub_workflow" && step.SubWorkflowID != "") {
			problem(w, http.StatusBadRequest, "Select an existing playbook for each Sub-workflow node.")
			return
		}
	}
	item := authoredPlaybook{Title: input.Title, Action: input.Action, Minutes: input.Minutes, Steps: input.Steps, Wait: input.Wait}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,44))`, p.Tenant); err != nil {
			return err
		}
		if item.Action == "sequence" {
			err := resolveSubWorkflows(item.Steps, func(id string) (authoredPlaybook, error) {
				var child authoredPlaybook
				err := tx.QueryRow(ctx, `SELECT title, action, duration_minutes, steps, wait_seconds
     FROM omnitrix.authored_playbooks WHERE tenant=$1 AND id=$2`, p.Tenant, id).
					Scan(&child.Title, &child.Action, &child.Minutes, &child.Steps, &child.Wait)
				if errors.Is(err, pgx.ErrNoRows) {
					return child, errSubWorkflow
				}
				return child, err
			})
			if err != nil {
				return err
			}
			minutes, ok := validatedSteps(item.Steps)
			if !ok {
				return errPlaybookSteps
			}
			item.Minutes = minutes
		}
		err := tx.QueryRow(ctx, `INSERT INTO omnitrix.authored_playbooks (tenant,title,action,duration_minutes,steps,wait_seconds)
			SELECT $1,$2,$3,$4,$5,$6 WHERE (SELECT count(*) FROM omnitrix.authored_playbooks WHERE tenant=$1)<250
			RETURNING id::text`, p.Tenant, item.Title, item.Action, item.Minutes, item.Steps, item.Wait).Scan(&item.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPlaybookCapacity
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "response.playbook_created", item.ID,
			map[string]any{"title": item.Title, "action": item.Action, "duration_minutes": item.Minutes, "steps": item.Steps, "wait_seconds": item.Wait})
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, errSubWorkflowCycle):
		problem(w, http.StatusBadRequest, "A Sub-workflow calls a playbook already on its own path. Choose a different playbook.")
	case errors.Is(err, errSubWorkflowDepth):
		problem(w, http.StatusBadRequest, "A workflow can call Sub-workflows up to four levels deep.")
	case errors.Is(err, errSubWorkflow):
		problem(w, http.StatusBadRequest, "Choose an existing playbook in this workspace.")
	case errors.Is(err, errPlaybookSteps):
		problem(w, http.StatusBadRequest, "Enter valid steps with distinct actions on each path, including reused playbooks. Set durations from 1 to 60 minutes and keep the expanded workflow to 32 steps.")
	case errors.Is(err, errPlaybookCapacity):
		problem(w, http.StatusConflict, "This workspace has reached the limit of 250 playbooks.")
	case errors.As(err, &pgErr) && pgErr.ConstraintName == "authored_playbook_title":
		problem(w, http.StatusConflict, "A playbook with that name already exists.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusCreated, item)
	}
}
