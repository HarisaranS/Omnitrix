package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestConcurrentComplianceScheduleRecovery(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for scheduled report integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store{pool}
	tenant := fmt.Sprintf("report-recovery-%d", time.Now().UnixNano())
	due := time.Now().UTC().Truncate(time.Second).Add(-49 * time.Hour)
	err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.compliance_schedules
			(tenant,name,framework,cadence,window_days,enabled,next_run)
			VALUES ($1,'Recovery','soc2','daily',7,true,$2),($1,'Paused','iso27001','daily',7,false,$2)`,
			tenant, due)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	results := make(chan error, 4)
	for range 4 {
		go func() {
			<-start
			results <- db.runDueComplianceSchedule(ctx, tenant)
		}()
	}
	close(start)
	for range 4 {
		err := <-results
		var pgErr *pgconn.PgError
		if err != nil && !(errors.As(err, &pgErr) && pgErr.Code == "40001") {
			t.Fatal(err)
		}
	}
	if err := db.runDueComplianceSchedule(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var count, audits int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.compliance_runs WHERE tenant=$1`, tenant).Scan(&count); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.audit WHERE tenant=$1 AND action='compliance.scheduled_report_generated'`, tenant).Scan(&audits); err != nil {
			return err
		}
		if count != 1 || audits != 1 {
			t.Fatalf("got %d runs and %d audits, want one of each", count, audits)
		}
		var report complianceReport
		var at, next time.Time
		if err := tx.QueryRow(ctx, `SELECT r.scheduled_at,s.next_run,r.report
			FROM omnitrix.compliance_runs r JOIN omnitrix.compliance_schedules s ON (s.tenant,s.id)=(r.tenant,r.schedule_id)
			WHERE r.tenant=$1`, tenant).Scan(&at, &next, &report); err != nil {
			return err
		}
		if !at.Equal(due.Add(48*time.Hour)) || !next.Equal(at.Add(24*time.Hour)) ||
			!report.To.Equal(at) || report.To.Sub(report.From) != 7*24*time.Hour || report.Tenant != tenant {
			t.Fatalf("unexpected recovered slot %s, next %s, report %+v", at, next, report)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
