package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var errTenableReview = errors.New("Tenable export requires record or asset review")
var errTenableBusy = errors.New("Tenable sync already running")

func tenableOnce(ctx context.Context, s store, tenants []string) error {
	tenant := os.Getenv("OMNITRIX_TENABLE_TENANT")
	if !slices.Contains(tenants, tenant) {
		return errors.New("invalid Tenable workspace")
	}
	return s.tenableTick(ctx, tenant, 0, func(ctx context.Context) error { return runTenable(ctx, s, tenants) })
}

func (s store) tenableWorker(ctx context.Context, tenant string, minutes int, tenants []string) {
	timer := time.NewTicker(30 * time.Second)
	defer timer.Stop()
	for ctx.Err() == nil {
		err := s.tenableTick(ctx, tenant, minutes, func(ctx context.Context) error { return runTenable(ctx, s, tenants) })
		if err != nil {
			slog.Warn("Tenable worker requires attention", "workspace", tenant, "type", errorType(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

// A crashed worker loses its lease after the maximum export duration plus five minutes.
func (s store) tenableTick(ctx context.Context, tenant string, minutes int, run func(context.Context) error) error {
	var id string
	err := s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO omnitrix.tenable_schedule AS t(tenant,minutes,started,status,next_run,run_id)
 VALUES($1,$2,now(),'running',now()+interval '50 minutes',gen_random_uuid())
 ON CONFLICT(tenant) DO UPDATE SET minutes=case when $2=0 then t.minutes else $2 end,
 started=now(),status='running',next_run=excluded.next_run,run_id=excluded.run_id,requested=false
 WHERE t.next_run IS NULL OR t.next_run<=now() OR (t.status<>'running' AND ($2=0 OR t.requested OR t.minutes<>$2))
 RETURNING run_id::text`, tenant, minutes).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			if minutes == 0 {
				return errTenableBusy
			}
			return nil
		}
		return err
	})
	if err != nil || id == "" {
		return err
	}
	job, cancel := context.WithTimeout(ctx, 45*time.Minute)
	result := run(job)
	cancel()
	status, reason := "healthy", ""
	if errors.Is(result, errTenableReview) {
		status = "review"
		reason = "Check unmatched assets, conflicting findings or invalid records."
	} else if result != nil {
		status = "failed"
		reason = "Check credential files, export permissions and provider availability."
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	err = s.transaction(finish, tenant, func(tx pgx.Tx) error {
		tag, e := tx.Exec(finish, `UPDATE omnitrix.tenable_schedule SET finished=now(),status=$3,reason=$4,
 success=case when $3='healthy' then now() else success end,
 failures=case when $3='failed' then failures+1 else 0 end,
 next_run=case when minutes=0 then null when requested then now()
 when $3='failed' then now()+make_interval(mins=>least(minutes,60,1<<least(failures,6)))
 else now()+make_interval(mins=>minutes) end
 WHERE tenant=$1 AND run_id=$2`, tenant, id, status, reason)
		if e == nil && tag.RowsAffected() != 1 {
			return errTenableBusy
		}
		return e
	})
	if err != nil {
		return err
	}
	if result != nil {
		return errors.New(reason)
	}
	return nil
}

func (s server) tenableHealth(w http.ResponseWriter, r *http.Request, p session) {
	after := r.URL.Query().Get("after")
	if after != "" && !uuidPattern.MatchString(after) {
		problem(w, 400, "Invalid page.")
		return
	}
	var data json.RawMessage
	err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT jsonb_build_object('schedule',(SELECT to_jsonb(t)-'tenant'-'run_id' ||
 jsonb_build_object('late',coalesce(next_run<now()-interval '1 minute',false)) FROM omnitrix.tenable_schedule t WHERE tenant=$1),
 'total',(SELECT count(*) FROM omnitrix.tenable_assets WHERE tenant=$1 AND asset_id IS NULL),
 'items',coalesce((SELECT jsonb_agg(x ORDER BY external_id) FROM (SELECT external_id,fqdn FROM omnitrix.tenable_assets
 WHERE tenant=$1 AND asset_id IS NULL AND ($2='' OR external_id>nullif($2,'')::uuid) ORDER BY external_id LIMIT 21)x),'[]'))`, p.Tenant, after).Scan(&data)
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, 200, data)
}

func (s server) matchTenable(w http.ResponseWriter, r *http.Request, p session) {
	var b struct {
		External string `json:"external_id"`
		Asset    string `json:"asset_id"`
		FQDN     string `json:"fqdn"`
	}
	if !readJSON(w, r, 2048, &b) {
		return
	}
	if !uuidPattern.MatchString(b.External) || !uuidPattern.MatchString(b.Asset) {
		problem(w, 400, "Choose a valid asset.")
		return
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, `UPDATE omnitrix.tenable_assets SET asset_id=$3 WHERE tenant=$1 AND external_id=$2 AND asset_id IS NULL AND fqdn=$4
 AND EXISTS(SELECT FROM omnitrix.assets WHERE tenant=$1 AND id=$3)`, p.Tenant, b.External, b.Asset, b.FQDN)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		if _, e = tx.Exec(ctx, `UPDATE omnitrix.tenable_schedule SET requested=true WHERE tenant=$1 AND minutes>0`, p.Tenant); e != nil {
			return e
		}
		return auditRead(ctx, tx, p, "tenable.asset_matched", b.Asset, map[string]any{"external_id": b.External, "explicit": true})
	})
	var pg *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pg) && pg.Code == "23505" {
		problem(w, 409, "Asset unavailable or already linked. Refresh and select another asset.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, 200, map[string]bool{"matched": true})
}
