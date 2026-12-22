package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDashboardLifecycle(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for dashboard integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	a, b := fmt.Sprintf("metrics-a-%d", time.Now().UnixNano()), fmt.Sprintf("metrics-b-%d", time.Now().UnixNano())
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q,%q],"memberships":[{"tenant":%q,"subject":"analyst","role":"analyst"},{"tenant":%q,"subject":"other","role":"analyst"}]}`, a, b, a, b)))
	if err != nil {
		t.Fatal(err)
	}
	s := server{db: store{pool}, config: cfg, proxySecret: "metrics-test-proxy-fixture-no-secret"}
	alertAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	seed := func(tenant, key string, age time.Duration, replayed bool, status string, resolution *time.Time) {
		t.Helper()
		err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `WITH event AS (
				INSERT INTO omnitrix.events (tenant,source,source_event_id,received_at,normalized,was_replayed,processed_at)
				VALUES ($1,'metrics',$2,$3,jsonb_build_object('time',$4::bigint),$5,$3) RETURNING id
			), alert AS (
				INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity,created_at)
				SELECT $1,id,gen_random_uuid(),1,'Fixture','medium',$3 FROM event RETURNING id
			)
			INSERT INTO omnitrix.cases (tenant,alert_id,status,created_at,updated_at,resolved_at)
			SELECT $1,id,$6,$3,coalesce($7,$3),$7 FROM alert`, tenant, key, alertAt, alertAt.Add(-age).UnixMilli(), replayed, status, resolution)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	resolved := alertAt.Add(30 * time.Second)
	seed(a, "confirmed", 10*time.Second, false, "confirmed", &resolved)
	seed(a, "reopened", 50*time.Second, false, "investigating", nil)
	seed(a, "replayed", time.Hour, true, "confirmed", &resolved)
	seed(a, "future-source-time", -time.Second, false, "open", nil)
	seed(b, "other", time.Hour, false, "confirmed", &resolved)
	dashboard := func(tenant, subject string, status int) dashboardLifecycle {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/tenants/"+tenant+"/dashboard?range=7d", nil)
		r.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		r.Header.Set("X-Omnitrix-Subject", subject)
		rec := httptest.NewRecorder()
		s.routes(http.NotFoundHandler()).ServeHTTP(rec, r)
		if rec.Code != status {
			t.Fatalf("dashboard status %d, expected %d: %s", rec.Code, status, rec.Body)
		}
		var data dashboardResult
		if status == 200 && json.Unmarshal(rec.Body.Bytes(), &data) != nil {
			t.Fatal("could not decode dashboard")
		}
		return data.Lifecycle
	}
	dashboard(b, "analyst", 403)
	got := dashboard(a, "analyst", 200)
	if got.DetectionSamples != 2 || got.ResolutionSamples != 1 ||
		got.MeanDetectionSeconds == nil || math.Abs(*got.MeanDetectionSeconds-30) > 0.001 ||
		got.MeanResolutionSeconds == nil || math.Abs(*got.MeanResolutionSeconds-30) > 0.001 {
		t.Fatalf("unexpected lifecycle metrics: %+v", got)
	}
	other := dashboard(b, "other", 200)
	if other.DetectionSamples != 1 || other.MeanDetectionSeconds == nil || math.Abs(*other.MeanDetectionSeconds-3600) > 0.001 {
		t.Fatalf("unexpected other workspace lifecycle metrics: %+v", other)
	}
}
