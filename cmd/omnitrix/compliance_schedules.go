package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type reportSchedule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Framework string    `json:"framework"`
	Cadence   string    `json:"cadence"`
	Days      int       `json:"days"`
	Enabled   bool      `json:"enabled"`
	Next      time.Time `json:"next_run"`
	Revision  int       `json:"revision"`
}

type scheduledReportRun struct {
	ID        string    `json:"id"`
	At        time.Time `json:"scheduled_at"`
	Finished  time.Time `json:"finished_at"`
	Framework string    `json:"framework"`
	Days      int       `json:"days"`
	Succeeded bool      `json:"succeeded"`
}

const scheduleFields = "id::text,name,framework,cadence,window_days,enabled,next_run,revision"

func scanSchedule(row pgx.Row) (reportSchedule, error) {
	var item reportSchedule
	err := row.Scan(&item.ID, &item.Name, &item.Framework, &item.Cadence, &item.Days, &item.Enabled, &item.Next, &item.Revision)
	return item, err
}

func (s server) complianceSchedules(w http.ResponseWriter, r *http.Request, p session) {
	items := []reportSchedule{}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+scheduleFields+" FROM omnitrix.compliance_schedules WHERE tenant=$1 ORDER BY lower(name),id", p.Tenant)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (reportSchedule, error) { return scanSchedule(row) })
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, items)
}

var errScheduleLimit = errors.New("compliance schedule limit reached")

func (s server) saveComplianceSchedule(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Name      string    `json:"name"`
		Framework string    `json:"framework"`
		Cadence   string    `json:"cadence"`
		Days      int       `json:"days"`
		Enabled   bool      `json:"enabled"`
		Next      time.Time `json:"next_run"`
		Revision  int       `json:"revision"`
	}
	if !readJSON(w, r, 2048, &input) {
		return
	}
	id := r.PathValue("id")
	now := time.Now().UTC()
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || utf8.RuneCountInString(input.Name) > 100 || strings.ContainsFunc(input.Name, unicode.IsControl) ||
		len(evidenceFrameworks[input.Framework].controls) == 0 || (input.Cadence != "daily" && input.Cadence != "weekly") ||
		input.Days < 1 || input.Days > 90 || input.Next.After(now.AddDate(1, 0, 0)) ||
		(!input.Next.IsZero() && input.Next.Before(now.Add(-time.Minute))) ||
		(id == "" && input.Revision != 0) || (id != "" && input.Revision < 1) {
		problem(w, http.StatusBadRequest, "Enter a name, framework, daily or weekly cadence, and a reporting window from 1 to 90 days. Choose a start within the next year or leave it blank.")
		return
	}

	start := input.Next
	if start.IsZero() {
		start = now
	}
	var item reportSchedule
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		action := "compliance.schedule_created"
		if id == "" {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,46))", p.Tenant); err != nil {
				return err
			}
			var err error
			item, err = scanSchedule(tx.QueryRow(ctx, `INSERT INTO omnitrix.compliance_schedules
				(tenant,name,framework,cadence,window_days,enabled,next_run)
				SELECT $1,$2,$3,$4,$5,$6,$7 WHERE (SELECT count(*) FROM omnitrix.compliance_schedules WHERE tenant=$1)<50
				RETURNING `+scheduleFields, p.Tenant, input.Name, input.Framework, input.Cadence, input.Days, input.Enabled, start))
			if errors.Is(err, pgx.ErrNoRows) {
				return errScheduleLimit
			}
			if err != nil {
				return err
			}
		} else {
			action = "compliance.schedule_updated"
			current, err := scanSchedule(tx.QueryRow(ctx, "SELECT "+scheduleFields+" FROM omnitrix.compliance_schedules WHERE tenant=$1 AND id=$2 FOR UPDATE", p.Tenant, id))
			if err != nil {
				return err
			}
			if current.Revision != input.Revision {
				return errRevision
			}
			if input.Next.IsZero() {
				start = current.Next
				if input.Enabled && !current.Enabled && start.Before(now) {
					start = now
				}
			}
			item, err = scanSchedule(tx.QueryRow(ctx, `UPDATE omnitrix.compliance_schedules
				SET name=$3,framework=$4,cadence=$5,window_days=$6,enabled=$7,next_run=$8,revision=revision+1
				WHERE tenant=$1 AND id=$2 RETURNING `+scheduleFields,
				p.Tenant, id, input.Name, input.Framework, input.Cadence, input.Days, input.Enabled, start))
			if err != nil {
				return err
			}
		}
		return audit(ctx, tx, p.Tenant, p.actor(), action, item.ID, map[string]any{
			"name": item.Name, "framework": item.Framework, "cadence": item.Cadence,
			"days": item.Days, "enabled": item.Enabled, "next_run": item.Next, "revision": item.Revision,
		})
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, errRevision):
		problem(w, http.StatusConflict, "The schedule changed. Reload it before editing.")
	case errors.Is(err, errScheduleLimit):
		problem(w, http.StatusConflict, "This workspace has reached the limit of 50 compliance schedules.")
	case errors.As(err, &pgErr) && pgErr.ConstraintName == "compliance_schedule_name":
		problem(w, http.StatusConflict, "A schedule with that name already exists.")
	case err != nil:
		dbError(w, err)
	case id == "":
		reply(w, http.StatusCreated, item)
	default:
		reply(w, http.StatusOK, item)
	}
}

func (s server) complianceRunHistory(w http.ResponseWriter, r *http.Request, p session) {
	items := []scheduledReportRun{}
	ctx, id := r.Context(), r.PathValue("id")
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var found bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.compliance_schedules WHERE tenant=$1 AND id=$2)", p.Tenant, id).Scan(&found); err != nil {
			return err
		}
		if !found {
			return pgx.ErrNoRows
		}
		rows, err := tx.Query(ctx, `SELECT id::text,scheduled_at,finished_at,framework,window_days,report IS NOT NULL
			FROM omnitrix.compliance_runs WHERE tenant=$1 AND schedule_id=$2 ORDER BY scheduled_at DESC LIMIT 50`, p.Tenant, id)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[scheduledReportRun])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, items)
}

func (s server) scheduledComplianceReport(w http.ResponseWriter, r *http.Request, p session) {
	ctx, id, run := r.Context(), r.PathValue("id"), r.PathValue("run")
	if !uuidPattern.MatchString(run) {
		problem(w, http.StatusNotFound, "Report run not found.")
		return
	}
	var report complianceReport
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT report FROM omnitrix.compliance_runs
			WHERE tenant=$1 AND schedule_id=$2 AND id=$3 AND report IS NOT NULL`, p.Tenant, id, run).Scan(&report); err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "compliance.scheduled_report_read", run, map[string]string{"schedule_id": id})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, report)
}

func (s store) runDueComplianceSchedule(ctx context.Context, tenant string) error {
	return s.transactionOptions(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		item, err := scanSchedule(tx.QueryRow(ctx, "SELECT "+scheduleFields+` FROM omnitrix.compliance_schedules
			WHERE tenant=$1 AND enabled AND next_run<=$2 ORDER BY next_run,id LIMIT 1 FOR UPDATE SKIP LOCKED`, tenant, now))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		interval := 24 * time.Hour
		if item.Cadence == "weekly" {
			interval *= 7
		}
		// Coalesce missed occurrences into the most recent due window.
		at := item.Next.Add((now.Sub(item.Next) / interval) * interval)
		from := at.Add(-time.Duration(item.Days) * 24 * time.Hour)
		var payload *complianceReport
		var pgErr *pgconn.PgError
		err = pgx.BeginFunc(ctx, tx, func(snapshot pgx.Tx) error {
			report, err := buildComplianceReport(ctx, snapshot, tenant, item.Framework, from, at, now)
			if err == nil {
				payload = &report
			}
			return err
		})
		if err != nil {
			// Retry transient or connection-level failures by leaving the due slot intact.
			if !errors.As(err, &pgErr) || strings.HasPrefix(pgErr.Code, "40") || strings.HasPrefix(pgErr.Code, "08") ||
				strings.HasPrefix(pgErr.Code, "53") || strings.HasPrefix(pgErr.Code, "57") || pgErr.Code == "55P03" {
				return err
			}
			slog.Error("scheduled compliance report query failed", "tenant", tenant, "sqlstate", pgErr.Code)
		}
		var runID string
		if err := tx.QueryRow(ctx, `INSERT INTO omnitrix.compliance_runs (tenant,schedule_id,scheduled_at,framework,window_days,report)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`, tenant, item.ID, at, item.Framework, item.Days, payload).Scan(&runID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE omnitrix.compliance_schedules SET next_run=$3 WHERE tenant=$1 AND id=$2", tenant, item.ID, at.Add(interval)); err != nil {
			return err
		}
		action := "compliance.scheduled_report_generated"
		if payload == nil {
			action = "compliance.scheduled_report_failed"
		}
		return audit(ctx, tx, tenant, "system:compliance-scheduler", action, runID,
			map[string]any{"schedule_id": item.ID, "framework": item.Framework, "from": from, "to": at})
	})
}

func (s server) complianceScheduleWorker(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		for _, tenant := range s.config.Tenants {
			task, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.db.runDueComplianceSchedule(task, tenant)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("compliance scheduler tick failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
