package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type tenantDataPolicy struct {
	DailyEvents   int64 `json:"daily_events"`
	DailyBytes    int64 `json:"daily_bytes"`
	RetentionDays int   `json:"retention_days"`
}

type tenantUsage struct {
	Day    string `json:"day"`
	Events int64  `json:"accepted_events"`
	Bytes  int64  `json:"accepted_bytes"`
}

type dataPolicyView struct {
	Policy tenantDataPolicy `json:"policy"`
	Usage  tenantUsage      `json:"usage"`
}

const intakeDay = "(transaction_timestamp() AT TIME ZONE 'UTC')::date"

var errIntakeQuota = errors.New("tenant daily intake quota exceeded")

func respondIntakeQuota(w http.ResponseWriter) {
	now := time.Now().UTC()
	nextDay := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	w.Header().Set("Retry-After", strconv.FormatInt(int64(nextDay.Sub(now)/time.Second)+1, 10))
	problem(w, http.StatusTooManyRequests, "Workspace daily ingestion quota exceeded. Retry after the UTC reset or ask a workspace administrator to adjust the quota.")
}

func loadDataPolicy(ctx context.Context, tx pgx.Tx, tenant string) (dataPolicyView, error) {
	var view dataPolicyView
	err := tx.QueryRow(ctx, `SELECT coalesce(p.daily_events,0),coalesce(p.daily_bytes,0),coalesce(p.retention_days,0),
		to_char(`+intakeDay+`,'YYYY-MM-DD'),coalesce(u.accepted_events,0),coalesce(u.accepted_bytes,0)
		FROM (SELECT $1::text AS tenant) t
		LEFT JOIN omnitrix.tenant_data_policy p USING (tenant)
		LEFT JOIN omnitrix.tenant_ingestion_daily u ON u.tenant=t.tenant AND u.day=`+intakeDay, tenant).
		Scan(&view.Policy.DailyEvents, &view.Policy.DailyBytes, &view.Policy.RetentionDays,
			&view.Usage.Day, &view.Usage.Events, &view.Usage.Bytes)
	return view, err
}

func meterIntake(ctx context.Context, tx pgx.Tx, tenant string, count int, size int64) error {
	view, err := loadDataPolicy(ctx, tx, tenant)
	if err != nil {
		return err
	}
	totalEvents, totalBytes := view.Usage.Events+int64(count), view.Usage.Bytes+size
	if (view.Policy.DailyEvents > 0 && totalEvents > view.Policy.DailyEvents) ||
		(view.Policy.DailyBytes > 0 && totalBytes > view.Policy.DailyBytes) {
		return errIntakeQuota
	}
	_, err = tx.Exec(ctx, `INSERT INTO omnitrix.tenant_ingestion_daily (tenant,day,accepted_events,accepted_bytes)
		VALUES($1,`+intakeDay+`,$2,$3)
		ON CONFLICT (tenant,day) DO UPDATE SET
		accepted_events=excluded.accepted_events,accepted_bytes=excluded.accepted_bytes`, tenant, totalEvents, totalBytes)
	return err
}

func (s server) getDataPolicy(w http.ResponseWriter, r *http.Request, p session) {
	var view dataPolicyView
	err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
		var err error
		view, err = loadDataPolicy(r.Context(), tx, p.Tenant)
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, view)
}

func (s server) saveDataPolicy(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		DailyEvents   *int64 `json:"daily_events"`
		DailyBytes    *int64 `json:"daily_bytes"`
		RetentionDays *int   `json:"retention_days"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if input.DailyEvents == nil || input.DailyBytes == nil || input.RetentionDays == nil ||
		*input.DailyEvents < 0 || *input.DailyEvents > 10_000_000_000 ||
		*input.DailyBytes < 0 || *input.DailyBytes > 1_000_000_000_000_000 ||
		*input.RetentionDays < 0 || *input.RetentionDays > 3650 {
		problem(w, http.StatusBadRequest, "Enter valid daily event and byte quotas and retention in days.")
		return
	}
	next := tenantDataPolicy{DailyEvents: *input.DailyEvents, DailyBytes: *input.DailyBytes, RetentionDays: *input.RetentionDays}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockIntake(ctx, tx, p.Tenant); err != nil {
			return err
		}
		current, err := loadDataPolicy(ctx, tx, p.Tenant)
		if err != nil || current.Policy == next {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.tenant_data_policy (tenant,daily_events,daily_bytes,retention_days)
			VALUES($1,$2,$3,$4) ON CONFLICT(tenant) DO UPDATE SET
			daily_events=excluded.daily_events,daily_bytes=excluded.daily_bytes,retention_days=excluded.retention_days`,
			p.Tenant, next.DailyEvents, next.DailyBytes, next.RetentionDays); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "setup.data_policy_changed", p.Tenant,
			map[string]tenantDataPolicy{"before": current.Policy, "after": next})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, next)
}

func (s store) expireTenantEvents(ctx context.Context, tenant string) (int64, error) {
	var count int64
	err := s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		// A separate lock keeps retention off the ingestion path. Policy writes
		// and the sweep synchronize on the policy row.
		var days int
		err := tx.QueryRow(ctx, `SELECT retention_days FROM omnitrix.tenant_data_policy
			WHERE tenant=$1 AND retention_days>0 FOR SHARE`, tenant).Scan(&days)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		res, err := tx.Exec(ctx, `DELETE FROM omnitrix.events e USING (
			SELECT candidate.id FROM omnitrix.events candidate
			WHERE candidate.tenant=$1 AND candidate.processed_at IS NOT NULL
			AND candidate.received_at < statement_timestamp() - $2::integer * interval '24 hours'
			AND NOT EXISTS (SELECT FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=candidate.id)
			AND NOT EXISTS (SELECT FROM omnitrix.case_activity c WHERE c.tenant=$1 AND c.event_id=candidate.id)
			ORDER BY candidate.received_at,candidate.id LIMIT 500 FOR UPDATE OF candidate SKIP LOCKED
		) expired WHERE e.tenant=$1 AND e.id=expired.id`, tenant, days)
		if err != nil {
			return err
		}
		count = res.RowsAffected()
		if count == 0 {
			return nil
		}
		return audit(ctx, tx, tenant, "system:retention", "events.expired", "",
			map[string]int64{"events": count, "retention_days": int64(days)})
	})
	return count, err
}

func (s server) dataRetentionWorker(ctx context.Context) {
	for {
		delay := time.Minute
		for _, tenant := range s.config.Tenants {
			task, cancel := context.WithTimeout(ctx, 5*time.Second)
			count, err := s.db.expireTenantEvents(task, tenant)
			if err == nil && count == 500 {
				delay = time.Second
			}
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("event retention failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
