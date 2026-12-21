package main

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const caseTaskLimit = 64

type caseTask struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Owner     string    `json:"owner"`
	Completed bool      `json:"completed"`
	Revision  int       `json:"revision"`
	CreatedAt time.Time `json:"created_at"`
}

const caseTaskFields = "id::text,title,coalesce(owner,''),completed,revision,created_at"

func scanCaseTask(row pgx.Row) (caseTask, error) {
	var task caseTask
	err := row.Scan(&task.ID, &task.Title, &task.Owner, &task.Completed, &task.Revision, &task.CreatedAt)
	return task, err
}

var (
	errCaseTaskConflict = errors.New("case task conflict")
	errCaseTaskOwner    = errors.New("case task assignment is restricted")
)

func (s server) listCaseTasks(w http.ResponseWriter, r *http.Request, p session) {
	ctx, id := r.Context(), r.PathValue("id")
	var items []caseTask
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var present bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.cases WHERE tenant=$1 AND id=$2)", p.Tenant, id).Scan(&present); err != nil {
			return err
		}
		if !present {
			return pgx.ErrNoRows
		}
		rows, err := tx.Query(ctx, `SELECT `+caseTaskFields+` FROM omnitrix.case_tasks
			WHERE tenant=$1 AND case_id=$2 ORDER BY completed,created_at,id LIMIT $3`, p.Tenant, id, caseTaskLimit)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[caseTask])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"items": items})
}

func (s server) saveCaseTask(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		ID        string `json:"id,omitempty"`
		Title     string `json:"title"`
		Owner     string `json:"owner"`
		Completed bool   `json:"completed"`
		Revision  int    `json:"revision,omitempty"`
	}
	if !readJSON(w, r, 4096, &input) {
		return
	}
	create := r.Method == http.MethodPost
	id := r.PathValue("task")
	if create {
		id = input.ID
	}
	input.Title = strings.TrimSpace(input.Title)
	if !uuidPattern.MatchString(id) || input.Title == "" || utf8.RuneCountInString(input.Title) > 200 ||
		strings.ContainsFunc(input.Title, unicode.IsControl) ||
		(input.Owner != "" && !validSubject(input.Owner)) ||
		(create && (input.Completed || input.Revision != 0)) ||
		(!create && (input.ID != "" || input.Revision < 1 || input.Revision >= 2147483647)) {
		problem(w, http.StatusBadRequest, "Enter a task title up to 200 characters, a valid task ID, and the current revision for edits.")
		return
	}
	ctx, caseID := r.Context(), r.PathValue("id")
	var task caseTask
	status := http.StatusOK
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// Serialize checklist changes per case, including concurrent creation at the cap.
		var present int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.cases WHERE tenant=$1 AND id=$2 FOR NO KEY UPDATE",
			p.Tenant, caseID).Scan(&present); err != nil {
			return err
		}
		previous, err := scanCaseTask(tx.QueryRow(ctx, `SELECT `+caseTaskFields+`
			FROM omnitrix.case_tasks WHERE tenant=$1 AND case_id=$2 AND id=$3`, p.Tenant, caseID, id))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if create && previous.ID != "" {
			if previous.Title != input.Title || previous.Owner != input.Owner {
				return errCaseTaskConflict
			}
			task = previous
			return nil
		}
		if !create && previous.ID == "" {
			return pgx.ErrNoRows
		}
		if !create && previous.Revision != input.Revision {
			return errCaseTaskConflict
		}
		if previous.Owner != input.Owner {
			if !p.permits(caseCoordinate) {
				return errCaseTaskOwner
			}
			if input.Owner != "" {
				analysts, err := s.currentCaseAnalysts(ctx, tx, p.Tenant)
				if err != nil {
					return err
				}
				if !slices.Contains(analysts, input.Owner) {
					return errInvalidAssignee
				}
			}
		}
		kind := "task_added"
		var row pgx.Row
		if create {
			var count int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM omnitrix.case_tasks WHERE tenant=$1 AND case_id=$2", p.Tenant, caseID).Scan(&count); err != nil {
				return err
			}
			if count >= caseTaskLimit {
				return errCaseTaskConflict
			}
			row = tx.QueryRow(ctx, `INSERT INTO omnitrix.case_tasks (tenant,case_id,id,title,owner)
				VALUES ($1,$2,$3,$4,nullif($5,'')) RETURNING `+caseTaskFields, p.Tenant, caseID, id, input.Title, input.Owner)
			status = http.StatusCreated
		} else {
			if previous.Title == input.Title && previous.Owner == input.Owner && previous.Completed == input.Completed {
				task = previous
				return nil
			}
			kind = "task_updated"
			if previous.Completed != input.Completed {
				kind = "task_reopened"
				if input.Completed {
					kind = "task_completed"
				}
			}
			row = tx.QueryRow(ctx, `UPDATE omnitrix.case_tasks SET title=$4,owner=nullif($5,''),completed=$6,revision=revision+1
				WHERE tenant=$1 AND case_id=$2 AND id=$3 RETURNING `+caseTaskFields, p.Tenant, caseID, id, input.Title, input.Owner, input.Completed)
		}
		task, err = scanCaseTask(row)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_task_activity (tenant,case_id,task_id,actor,kind,title,owner)
			VALUES ($1,$2,$3,$4,$5,$6,nullif($7,''))`, p.Tenant, caseID, id, p.actor(), kind, task.Title, task.Owner); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "case."+kind, caseID, map[string]any{
			"task_id": id, "revision": task.Revision, "previous_owner": previous.Owner, "owner": task.Owner,
			"previous_completed": previous.Completed, "completed": task.Completed,
		})
	})
	switch {
	case errors.Is(err, errCaseTaskConflict):
		problem(w, http.StatusConflict, "The task changed, its request ID was reused, or the checklist reached 64 tasks. Refresh the case.")
	case errors.Is(err, errCaseTaskOwner):
		problem(w, http.StatusForbidden, "Task assignments require case coordination access.")
	case errors.Is(err, errInvalidAssignee):
		problem(w, http.StatusBadRequest, "Choose a direct analyst in this workspace.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, status, task)
	}
}
