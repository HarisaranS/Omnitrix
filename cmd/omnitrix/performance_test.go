package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPerformanceSettings(t *testing.T) {
	if _, err := parseConfig([]byte(`{"tenants":["x"],"alert_target_seconds":86401}`)); err == nil {
		t.Fatal("unsafe target")
	}
	for _, q := range []string{"range=30d", "source=%20"} {
		w := httptest.NewRecorder()
		server{}.pipelinePerformance(w, httptest.NewRequest("GET", "/?"+q, nil), session{})
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
}
func TestPipelinePerformance(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}, config: configuration{AlertTargetSeconds: 45}}
	tenant := fmt.Sprintf("latency-%d", time.Now().UnixNano())
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH sample AS (
   INSERT INTO omnitrix.events(tenant,source,source_event_id,received_at,processed_at,normalized,was_replayed)
   SELECT $1,CASE WHEN i>3 THEN 'burst' ELSE 'primary' END,i::text,now()-interval '5 minutes',
   CASE WHEN i<>2 THEN now()-interval '298 seconds' END,
   jsonb_build_object('time',floor(extract(epoch FROM now())*1000)-CASE WHEN i=2 THEN 0 ELSE 310000 END),i=3
   FROM generate_series(1,504)i RETURNING tenant,id,source_event_id)
   INSERT INTO omnitrix.alerts(tenant,event_id,rule_id,rule_version,title,severity,created_at)
   SELECT tenant,id,gen_random_uuid(),1,'Latency','high',now()-interval '230 seconds' FROM sample WHERE source_event_id='1'`, tenant)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(space, query string, n int) performanceBucket {
		t.Helper()
		w := httptest.NewRecorder()
		s.pipelinePerformance(w, httptest.NewRequest("GET", "/?"+query, nil), session{Tenant: space, Subject: "analyst"})
		var r pipelineReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Buckets) != n || r.Target != 45 {
			t.Fatal(w.Code, w.Body.String())
		}
		return r.Buckets[n-1]
	}
	b := read(tenant, "source=primary", 24)
	if b.Events != 3 || b.Pending != 1 || b.Ahead != 1 || b.Replayed != 1 || b.Alerts != 1 || b.Alert == nil || *b.Alert != 70 || b.Process == nil || *b.Process != 2 || b.Ingest == nil || *b.Ingest < 10 || *b.Ingest > 10.01 {
		t.Fatalf("%+v", b)
	}
	if b = read(tenant, "range=7d", 7); !b.Limited || b.Events != 500 {
		t.Fatal(b)
	}
	if b = read(tenant+"-other", "source=primary", 24); b.Events != 0 || b.Alert != nil || b.Process != nil || b.Ingest != nil {
		t.Fatal(b)
	}
}
