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
}

func (s server) listPlaybooks(w http.ResponseWriter, r *http.Request, p session) {
	items := []authoredPlaybook{}
	err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id::text,title,action,duration_minutes,steps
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

var errPlaybookCapacity = errors.New("workspace playbook capacity reached")

func (s server) createPlaybook(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Title   string         `json:"title"`
		Action  string         `json:"action"`
		Minutes int            `json:"duration_minutes"`
		Steps   []playbookStep `json:"steps"`
	}
	if !readJSON(w, r, 2048, &input) {
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	valid := responseEffect(input.Action) != "" && input.Minutes >= 1 && input.Minutes <= 60
	if input.Steps != nil {
		minutes, ok := validatedSteps(input.Steps)
		valid = ok && input.Action == "" && input.Minutes == 0
		input.Action, input.Minutes = "sequence", minutes
	} else {
		input.Steps = []playbookStep{}
	}
	if input.Title == "" || utf8.RuneCountInString(input.Title) > 100 || strings.ContainsFunc(input.Title, unicode.IsControl) ||
		!valid {
		problem(w, http.StatusBadRequest, "Enter a name and valid steps. Use each action once with a duration of 1 to 60 minutes.")
		return
	}
	item := authoredPlaybook{Title: input.Title, Action: input.Action, Minutes: input.Minutes, Steps: input.Steps}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,44))`, p.Tenant); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO omnitrix.authored_playbooks (tenant,title,action,duration_minutes,steps)
			SELECT $1,$2,$3,$4,$5 WHERE (SELECT count(*) FROM omnitrix.authored_playbooks WHERE tenant=$1)<250
			RETURNING id::text`, p.Tenant, item.Title, item.Action, item.Minutes, item.Steps).Scan(&item.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPlaybookCapacity
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "response.playbook_created", item.ID,
			map[string]any{"title": item.Title, "action": item.Action, "duration_minutes": item.Minutes, "steps": item.Steps})
	})
	var pgErr *pgconn.PgError
	switch {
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
