package main

import (
	"errors"
	"net/http"

	collectorprotocol "github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/jackc/pgx/v5"
)

func (s server) reportCollectorStatus(w http.ResponseWriter, r *http.Request) {
	credential, ok := s.collectorCredential(w, r)
	if !ok {
		return
	}
	var report collectorprotocol.Report
	if !readJSON(w, r, 1024, &report) {
		return
	}
	if !report.Valid() {
		problem(w, http.StatusBadRequest, "Invalid collector status.")
		return
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, credential.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1 || '/' || $2,15))`, credential.Tenant, credential.Source); err != nil {
			return err
		}
		var state, code string
		var attempt int
		err := tx.QueryRow(ctx, `SELECT state,coalesce(error_code,''),attempt FROM omnitrix.collector_health
			WHERE tenant=$1 AND source=$2`, credential.Tenant, credential.Source).Scan(&state, &code, &attempt)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO omnitrix.collector_health AS existing
			(tenant, source, state, error_code, attempt, reported_at, last_success_at)
			VALUES ($1, $2, $3, nullif($4,''), $5, statement_timestamp(),
				CASE WHEN $3='healthy' THEN statement_timestamp() END)
			ON CONFLICT (tenant, source) DO UPDATE SET state=excluded.state,
				error_code=excluded.error_code, attempt=excluded.attempt, reported_at=excluded.reported_at,
				last_success_at=coalesce(excluded.last_success_at, existing.last_success_at)
			WHERE existing.reported_at <= excluded.reported_at`,
			credential.Tenant, credential.Source, report.State, report.ErrorCode, report.Attempt)
		if err != nil {
			return err
		}
		if state == report.State && code == report.ErrorCode && attempt == report.Attempt {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO omnitrix.connector_history(tenant,source,kind,state,error_code,attempt)
			VALUES($1,$2,'poll',$3,nullif($4,''),$5)`, credential.Tenant, credential.Source, report.State, report.ErrorCode, report.Attempt)
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
