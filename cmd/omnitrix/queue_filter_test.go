package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestQueueFiltersBeforePagination(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for queue integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tenant := fmt.Sprintf("queue-%d", time.Now().UnixNano())
	const subject = "queue-analyst"
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"memberships":[{"tenant":%q,"subject":%q,"role":"analyst"}]}`, tenant, tenant, subject)))
	if err != nil {
		t.Fatal(err)
	}
	s := server{db: store{pool}, config: cfg, proxySecret: opaqueToken()}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH e AS (
			INSERT INTO omnitrix.events (tenant,source,source_event_id,normalized)
			SELECT $1,'queue',n::text,'{"class_uid":3002}' FROM generate_series(1,$2::int) n
			RETURNING id,source_event_id
		), a AS (
			INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity,created_at)
			SELECT $1,id,gen_random_uuid(),1,source_event_id,
			       CASE WHEN source_event_id::int <= $3 THEN 'high' ELSE 'low' END,
			       statement_timestamp() + source_event_id::int * interval '1 second'
			FROM e RETURNING id, title, created_at, severity
		)
		INSERT INTO omnitrix.cases (tenant,alert_id,status,assigned_to,created_at)
		SELECT $1,id,CASE WHEN severity='high' THEN 'investigating' ELSE 'open' END,
		       CASE WHEN title='1' THEN NULL ELSE $4 END,created_at FROM a`,
			tenant, 2*pageSize+2, pageSize+1, subject)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := s.routes(http.NotFoundHandler())
	call := func(path string, status int, result any) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/tenants/"+tenant+path, nil).WithContext(ctx)
		r.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		r.Header.Set("X-Omnitrix-Subject", subject)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, r)
		if res.Code != status {
			t.Fatalf("%s: got %d, want %d: %s", path, res.Code, status, res.Body)
		}
		if result != nil {
			if err := json.Unmarshal(res.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
	}
	var first, last page[alertRow]
	call("/alerts?severity=high", 200, &first)
	if len(first.Items) != pageSize || first.Next == "" {
		t.Fatalf("unexpected filtered first page size %d or cursor %q", len(first.Items), first.Next)
	}
	for _, item := range first.Items {
		if item.Severity != "high" {
			t.Fatalf("unexpected alert severity %s", item.Severity)
		}
	}
	call("/alerts?severity=high&after="+first.Next, 200, &last)
	if len(last.Items) != 1 || last.Items[0].Title != "1" || last.Next != "" {
		t.Fatalf("unexpected filtered second page: %+v", last)
	}
	var mine, unassigned page[caseRow]
	call("/cases?severity=high&status=investigating&assignee=mine", 200, &mine)
	if len(mine.Items) != pageSize || mine.Next != "" {
		t.Fatalf("unexpected assigned case count %d or cursor %q", len(mine.Items), mine.Next)
	}
	call("/cases?severity=high&status=investigating&assignee=unassigned", 200, &unassigned)
	if len(unassigned.Items) != 1 || unassigned.Items[0].Title != "1" {
		t.Fatalf("unexpected unassigned cases: %+v", unassigned)
	}
	call("/cases?status=unknown", 400, nil)
	call("/cases?assignee=unknown", 400, nil)
	call("/alerts?severity=unknown", 400, nil)
}
