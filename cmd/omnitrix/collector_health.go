package main

import (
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
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.collector_health AS existing
			(tenant, source, state, error_code, attempt, reported_at, last_success_at)
			VALUES ($1, $2, $3, nullif($4,''), $5, statement_timestamp(),
				CASE WHEN $3='healthy' THEN statement_timestamp() END)
			ON CONFLICT (tenant, source) DO UPDATE SET state=excluded.state,
				error_code=excluded.error_code, attempt=excluded.attempt, reported_at=excluded.reported_at,
				last_success_at=coalesce(excluded.last_success_at, existing.last_success_at)
			WHERE existing.reported_at <= excluded.reported_at`,
			credential.Tenant, credential.Source, report.State, report.ErrorCode, report.Attempt)
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
