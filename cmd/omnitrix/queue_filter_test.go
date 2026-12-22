package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q,%q],"memberships":[{"tenant":%q,"subject":%q,"role":"analyst"},{"tenant":%q,"subject":%q,"role":"analyst"}]}`, tenant, tenant+"-empty", tenant, subject, tenant+"-empty", subject)))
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
	request := func(workspace, user, path string, status int, result any) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/tenants/"+workspace+path, nil).WithContext(ctx)
		r.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		r.Header.Set("X-Omnitrix-Subject", user)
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
	call := func(path string, status int, result any) {
		t.Helper()
		request(tenant, subject, path, status, result)
	}
	var empty caseWorkload
	request(tenant+"-empty", subject, "/case-workload", 200, &empty)
	if empty.Active != 0 || empty.Mine != 0 || empty.Unassigned != 0 {
		t.Fatalf("another workspace leaked into totals: %+v", empty)
	}
	request(tenant, "outside-analyst", "/case-workload", 403, nil)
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
	deadline := func(title string, offset time.Duration) {
		t.Helper()
		err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE omnitrix.cases c SET sla_deadline=$3
				FROM omnitrix.alerts a WHERE (a.tenant,a.id)=(c.tenant,c.alert_id) AND c.tenant=$1 AND a.title=$2`,
				tenant, title, time.Now().Add(offset))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	type rankedRow struct {
		Title    string         `json:"title"`
		Priority triagePriority `json:"triage_priority"`
	}
	deadline("1", 30*time.Minute)
	deadline("2", -time.Minute)
	var work caseWorkload
	call("/case-workload", 200, &work)
	if work.Active != 2*pageSize+2 || work.Mine != 2*pageSize+1 || work.Unassigned != 1 || work.Due != 1 || work.Overdue != 1 || work.AsOf.IsZero() {
		t.Fatalf("unexpected workload: %+v", work)
	}
	if work.OwnerCount != 1 || len(work.Analysts) != 1 || work.Analysts[0].Owner != subject || work.Analysts[0].Active != work.Mine || work.Analysts[0].Overdue != 1 || work.Analysts[0].Due != 0 {
		t.Fatalf("incorrect workload by owner: %+v", work)
	}
	var unattended page[rankedRow]
	call("/cases?status=active&assignee=unassigned&sort=priority", 200, &unattended)
	if len(unattended.Items) != 1 || unattended.Items[0].Title != "1" {
		t.Fatal("active case drill-down mismatch")
	}
	for _, path := range []string{"/alerts", "/cases"} {
		var a, b page[rankedRow]
		call(path+"?sort=priority", 200, &a)
		if len(a.Items) != pageSize || a.Items[0].Title != "2" || a.Items[0].Priority.Score != 75 ||
			a.Items[1].Title != "1" || a.Items[1].Priority.Score != 70 || a.AsOf == nil {
			t.Fatalf("%s did not rank older urgent entries ahead of the first page", path)
		}
		call(path+"?"+url.Values{"sort": {"priority"}, "after": {a.Next}, "at": {a.AsOf.Format(time.RFC3339Nano)}}.Encode(), 200, &b)
		if len(b.Items) != pageSize || b.AsOf == nil || !b.AsOf.Equal(*a.AsOf) || b.Items[0].Title == a.Items[pageSize-1].Title {
			t.Fatalf("%s did not page the ranked results at the same reference time", path)
		}
		var due page[rankedRow]
		call(path+"?sla=due_soon", 200, &due)
		if len(due.Items) != 1 || due.Items[0].Title != "1" {
			t.Fatalf("%s SLA filter missed the oldest qualifying entry: %+v", path, due)
		}
	}
	deadline("2", 2*time.Hour)
	call("/case-workload", 200, &work)
	if work.Overdue != 0 || work.Due != 1 {
		t.Fatalf("stale SLA workload: %+v", work)
	}
	for _, path := range []string{"/alerts", "/cases"} {
		var changed page[rankedRow]
		call(path+"?sort=priority", 200, &changed)
		if len(changed.Items) != pageSize || changed.Items[0].Title != "1" || changed.Items[0].Priority.Score != 70 ||
			changed.Items[1].Title != "51" {
			t.Fatalf("%s did not rerank after the deadline changed", path)
		}
	}
	deadline("1", -time.Minute)
	for _, path := range []string{"/alerts", "/cases"} {
		var overdue page[rankedRow]
		call(path+"?sort=priority&sla=overdue", 200, &overdue)
		if len(overdue.Items) != 1 || overdue.Items[0].Title != "1" || overdue.Items[0].Priority.Score != 75 {
			t.Fatalf("%s overdue filter did not follow the updated deadline", path)
		}
	}
	call("/alerts?sort=bogus", 400, nil)
	call("/cases?sla=unknown", 400, nil)

	call("/cases?status=unknown", 400, nil)
	call("/cases?assignee=unknown", 400, nil)
	call("/alerts?severity=unknown", 400, nil)
}
