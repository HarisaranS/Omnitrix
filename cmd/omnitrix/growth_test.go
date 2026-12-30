package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestGrowthFlow(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for Stage 4 integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	suffix := time.Now().UnixNano()
	a, b := fmt.Sprintf("growth-a-%d", suffix), fmt.Sprintf("growth-b-%d", suffix)
	tokenA, tokenB := "collect-growth-a-local-fixture-key", "collect-growth-b-local-fixture-key"
	now := time.Now().UTC()
	future, past := now.Add(time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339)
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{
		"tenants":[%q,%q],
		"collectors":[{"tenant":%q,"source":"identity","sha256":"%x"},{"tenant":%q,"source":"identity","sha256":"%x"}],
		"memberships":[{"subject":"admin","tenant":%q,"role":"analyst","compliance_exports":true,"response_scopes":["response:request","response:review"]},{"subject":"reviewer","tenant":%q,"role":"analyst","response_scopes":["response:review"]}],
		"delegations":[
			{"provider":"partner","subject":"delegate","tenant":%q,"scopes":["alerts:read","events:read","cases:read"],"expires_at":%q},
			{"provider":"partner","subject":"writer","tenant":%q,"scopes":["cases:read","cases:write"],"expires_at":%q},
			{"provider":"partner","subject":"events-only","tenant":%q,"scopes":["events:read"],"expires_at":%q},
			{"provider":"partner","subject":"expired","tenant":%q,"scopes":["alerts:read"],"expires_at":%q}
		]}`, a, b, a, sha256.Sum256([]byte(tokenA)), b, sha256.Sum256([]byte(tokenB)), a, a, a, future, a, future, a, future, a, past)))
	if err != nil {
		t.Fatal(err)
	}
	s := server{db: store{pool}, config: cfg, proxySecret: "growth-test-proxy-fixture-no-secret"}
	api := httptest.NewServer(s.routes(http.NotFoundHandler()))
	defer api.Close()
	call := func(method, path, identity string, data any, status int, result any) {
		t.Helper()
		var body []byte
		if data != nil {
			var err error
			body, err = json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, api.URL+"/api/v1/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Omnitrix-Subject", identity)
		req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		req.Header.Set("X-Omnitrix-Request", "analyst-console")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+identity)
		resp, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.StatusCode, status, body)
		}
		if result != nil {
			if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
				t.Fatal(err)
			}
		}
	}
	fixture := func(id, actor string, stamp time.Time, status int) map[string]any {
		return map[string]any{"id": id, "event": map[string]any{
			"schema_version": "1.3.0", "time": stamp.UnixMilli(), "class_uid": 3002, "activity_id": 1,
			"status_id": status, "actor": actor, "message": "Investigation fixture",
		}, "raw": map[string]string{"marker": id}}
	}
	intake := func(token string, rows []map[string]any, expected ...string) {
		t.Helper()
		var result []intakeResult
		call("POST", "ingest/events", token, map[string]any{"records": rows}, 200, &result)
		if len(result) != len(expected) {
			t.Fatalf("unexpected intake results: %+v", result)
		}
		for i, item := range result {
			if item.Index != i || item.Status != expected[i] {
				t.Fatalf("unexpected result at %d: %+v", i, item)
			}
		}
	}

	path := "tenants/" + a
	var fleet operationsStatus
	call("GET", path+"/operations?overview=1", "delegate", nil, 403, nil)
	call("GET", path+"/operations?overview=1", "admin", nil, 200, &fleet)
	if fleet.Fleet == nil || fleet.Fleet.Total != 1 || fleet.Fleet.Waiting != 1 {
		t.Fatalf("unexpected fleet %+v", fleet)
	}
	var operations operationsStatus
	call("GET", path+"/operations", "delegate", nil, 403, nil)
	call("GET", "tenants/"+b+"/operations", "admin", nil, 403, nil)
	call("GET", path+"/operations?after=%20", "admin", nil, 400, nil)
	call("GET", path+"/operations", "admin", nil, 200, &operations)
	if operations.Pending != 0 || len(operations.Sources) != 1 ||
		operations.Sources[0].Status != "waiting" || operations.Sources[0].StaleMinutes != 60 {
		t.Fatalf("unexpected initial operations status: %+v", operations)
	}

	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.source_watch(tenant,source,monitoring_since)
			VALUES($1,'identity',statement_timestamp()-interval '61 minutes')`, a)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.sweepSourceWatch(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	call("GET", path+"/operations", "admin", nil, 200, &operations)
	if operations.MissingSources != 1 || operations.Sources[0].MissingSince == nil {
		t.Fatalf("missing-data alert was not opened: %+v", operations)
	}
	// An unhealthy source beyond the default page must still lead the overview.
	original := s.config.sources[a]
	many := make([]sourcePolicy, 0, sourcePageSize+2)
	for i := 0; i <= sourcePageSize; i++ {
		many = append(many, sourcePolicy{Source: fmt.Sprintf("agent-%03d", i), StaleMinutes: 60})
	}
	s.config.sources[a] = append(many, original...)
	var summary operationsStatus
	call("GET", path+"/operations?overview=1", "admin", nil, 200, &summary)
	var inventory operationsStatus
	call("GET", path+"/connectors", "admin", nil, 200, &inventory)
	if len(inventory.Sources) != sourcePageSize || inventory.Next != "agent-049" || inventory.Fleet.Total != 52 {
		t.Fatal(inventory)
	}
	call("GET", path+"/connectors?after="+inventory.Next, "admin", nil, 200, &inventory)
	if len(inventory.Sources) != 2 {
		t.Fatal(inventory)
	}
	call("GET", path+"/connectors?q=IDENTITY&state=attention", "admin", nil, 200, &inventory)
	if len(inventory.Sources) != 1 || inventory.Sources[0].Source != "identity" || inventory.Sources[0].MissingSince == nil {
		t.Fatal(inventory)
	}
	call("GET", path+"/connectors?state=bogus", "admin", nil, 400, nil)
	call("GET", path+"/connectors?limit=20", "admin", nil, 200, &inventory)
	if len(inventory.Sources) != 20 || inventory.Next != "agent-019" || inventory.Fleet.Total != 52 {
		t.Fatal(inventory)
	}
	call("GET", path+"/connectors?limit=20&after="+inventory.Next, "admin", nil, 200, &inventory)
	if len(inventory.Sources) != 20 || inventory.Next != "agent-039" {
		t.Fatal(inventory)
	}
	call("GET", path+"/connectors?limit=51", "admin", nil, 400, nil)
	call("GET", "tenants/"+b+"/connectors", "admin", nil, 403, nil)
	s.config.sources[a] = original
	if summary.Fleet == nil || summary.Fleet.Total != sourcePageSize+2 || len(summary.Sources) != 5 || summary.Sources[0].Source != "identity" || summary.MissingSources != 1 {
		t.Fatalf("connector overview lost an off-page problem: %+v", summary)
	}
	var healthHistory page[connectorHistoryEntry]
	historyPath := path + "/operations/health-history?source=identity"
	call("GET", historyPath, "admin", nil, 200, &healthHistory)
	if len(healthHistory.Items) != 1 || healthHistory.Items[0].Kind != "missing" {
		t.Fatalf("missing-data episode was duplicated: %+v", healthHistory)
	}

	failed := fixture("seed-failure", "shared-actor", now, 2)
	intake(tokenA, []map[string]any{
		failed, failed, fixture("seed-failure", "conflicting-actor", now, 2),
		fixture("previous", "shared-actor", now.Add(-time.Minute), 1),
		fixture("old", "shared-actor", now.Add(-time.Hour), 1),
		fixture("different-actor", "unrelated-actor", now, 1),
	}, "accepted", "duplicate", "conflict", "accepted", "accepted", "accepted")
	intake(tokenB, []map[string]any{fixture("foreign", "shared-actor", now, 2)}, "accepted")
	extra := make([]map[string]any, 51)
	expected := make([]string, len(extra))
	for i := range extra {
		extra[i] = fixture(fmt.Sprintf("page-%02d", i), "unrelated-actor", now, 1)
		expected[i] = "accepted"
	}
	intake(tokenA, extra, expected...)
	if err := s.sweepSourceWatch(ctx, a); err != nil {
		t.Fatal(err)
	}
	call("GET", historyPath, "admin", nil, 200, &healthHistory)
	if len(healthHistory.Items) != 2 || healthHistory.Items[0].Kind != "recovered" {
		t.Fatalf("missing-data alert did not recover: %+v", healthHistory)
	}
	call("GET", path+"/operations", "admin", nil, 200, &operations)
	if operations.MissingSources != 0 || operations.Sources[0].LagSeconds == nil {
		t.Fatalf("missing lag or unresolved missing-data alert: %+v", operations)
	}
	if operations.Pending != 55 || operations.OldestPendingAt == nil || len(operations.Sources) != 1 ||
		operations.Sources[0].Status != "recent" || operations.Sources[0].LastReceivedAt == nil {
		t.Fatalf("unexpected queued operations status: %+v", operations)
	}
	for _, tenant := range []string{a, b} {
		if _, err := s.db.process(ctx, tenant, rules); err != nil {
			t.Fatal(err)
		}
	}

	operations = operationsStatus{}
	call("GET", path+"/operations", "admin", nil, 200, &operations)
	if operations.Pending != 0 || operations.OldestPendingAt != nil {
		t.Fatalf("unexpected drained operations status: %+v", operations)
	}
	call("GET", path+"/dashboard", "delegate", nil, 403, nil)
	call("GET", "tenants/"+b+"/dashboard", "admin", nil, 403, nil)
	call("GET", path+"/dashboard?range=30d", "admin", nil, 400, nil)
	for _, period := range []struct {
		rangeName string
		length    int
	}{{"24h", 24}, {"7d", 7}} {
		var dashboard dashboardResult
		call("GET", path+"/dashboard?range="+period.rangeName, "admin", nil, 200, &dashboard)
		received, alerted := 0, 0
		for _, bucket := range dashboard.Buckets {
			received += bucket.Ingested
			alerted += bucket.Alerts
			if bucket.Alerts > 0 && (bucket.Medium != bucket.Alerts || bucket.DetectionDelaySeconds == nil) {
				t.Fatalf("invalid detection dashboard bucket: %+v", bucket)
			}
		}
		if len(dashboard.RuleActivity) != 1 || dashboard.RuleActivityLimited ||
			dashboard.RuleActivity[0].Source != "identity" || dashboard.RuleActivity[0].Version != 1 ||
			dashboard.RuleActivity[0].Alerts != 1 || dashboard.RuleActivity[0].LastAlertAt.IsZero() {
			t.Fatalf("unexpected tenant rule activity for %s: %+v", period.rangeName, dashboard.RuleActivity)
		}
		if len(dashboard.Buckets) != period.length || received != 55 || alerted != 1 ||
			dashboard.IngestionLimited || dashboard.DetectionLimited {
			t.Fatalf("unexpected dashboard for %s: %+v", period.rangeName, dashboard)
		}
	}
	var sessions []session
	call("GET", "session", "delegate", nil, 200, &sessions)
	if len(sessions) != 1 || sessions[0].Tenant != a || sessions[0].Provider != "partner" {
		t.Fatalf("unexpected delegated memberships: %+v", sessions)
	}
	call("GET", "session", "expired", nil, 403, nil)
	call("GET", "tenants/"+b+"/events", "delegate", nil, 403, nil)
	call("GET", path+"/alerts", "events-only", nil, 403, nil)
	call("GET", path+"/events", "writer", nil, 403, nil)

	var alerts page[alertRow]
	call("GET", path+"/alerts", "delegate", nil, 200, &alerts)
	if len(alerts.Items) != 1 {
		t.Fatalf("unexpected alerts: %+v", alerts)
	}
	alertPath := path + "/alerts/" + alerts.Items[0].ID
	var related investigation
	call("GET", alertPath+"/investigation", "delegate", nil, 200, &related)
	if len(related.Related) != 1 || related.Related[0].SourceID != "previous" {
		t.Fatalf("correlation crossed an actor, time, or tenant boundary: %+v", related)
	}
	// A late event is eligible by source time as soon as durable intake completes.
	intake(tokenA, []map[string]any{fixture("late", "shared-actor", now.Add(2*time.Minute), 1)}, "accepted")
	call("GET", alertPath+"/investigation", "delegate", nil, 200, &related)
	if len(related.Related) != 2 || related.Related[0].SourceID != "late" {
		t.Fatalf("late correlation missing: %+v", related)
	}

	search := path + "/events?q=investigation+fixture&source=identity&to=" + now.Add(time.Minute).Format(time.RFC3339)
	var huntStats huntSummary
	call("GET", search+"&summary=1&expression=message~FIXTURE", "delegate", nil, 200, &huntStats)
	var total int64
	for _, n := range huntStats.Bins {
		total += n
	}
	if total != 56 || !reflect.DeepEqual(huntStats.Fields["source"], []huntValue{{"identity", 56}}) {
		t.Fatalf("full hunt summary: %+v", huntStats)
	}
	call("GET", search+"&expression=raw%3Dprivate", "delegate", nil, 400, nil)
	var narrowed page[eventRow]
	call("GET", search+"&expression=actor%3Dshared-actor%0Asource_event_id%21%3Dlate", "delegate", nil, 200, &narrowed)
	if len(narrowed.Items) != 3 {
		t.Fatalf("advanced hunt returned %d", len(narrowed.Items))
	}
	var firstPage, secondPage page[eventRow]
	call("GET", search, "delegate", nil, 200, &firstPage)
	if len(firstPage.Items) != 50 || firstPage.Next == "" {
		t.Fatalf("unexpected first page: %d %q", len(firstPage.Items), firstPage.Next)
	}
	call("GET", search+"&after="+firstPage.Next, "delegate", nil, 200, &secondPage)
	if len(secondPage.Items) != 6 || secondPage.Next != "" || secondPage.Items[0].ID == firstPage.Next {
		t.Fatalf("unexpected next page: %d %q", len(secondPage.Items), secondPage.Next)
	}
	remainingEvents := append(firstPage.Items, secondPage.Items...)
	next := ""
	for _, size := range []int{20, 20, 16} {
		var result page[eventListRecord]
		call("GET", search+"&view=records&limit=20&after="+next, "delegate", nil, 200, &result)
		if len(result.Items) != size {
			t.Fatalf("expected %d matching events on the page, got %d", size, len(result.Items))
		}
		for i, item := range result.Items {
			if item.ID != remainingEvents[i].ID {
				t.Fatalf("event order changed at cursor %q offset %d", next, i)
			}
		}
		remainingEvents = remainingEvents[size:]
		next = result.Next
		if (next != "") != (len(remainingEvents) > 0) {
			t.Fatalf("unexpected event cursor %q for %d remaining records", next, len(remainingEvents))
		}
	}
	call("GET", search+"&limit=51", "delegate", nil, 400, nil)
	var matches page[eventRow]
	call("GET", path+"/events?q=investigation&actor=shared-actor", "events-only", nil, 200, &matches)
	if len(matches.Items) != 4 {
		t.Fatalf("unexpected actor search count: %d", len(matches.Items))
	}
	for _, item := range matches.Items {
		if item.AlertID != nil || item.SourceID == "foreign" {
			t.Fatalf("search leaked a restricted alert or tenant: %+v", item)
		}
	}
	var raw eventEvidence
	call("GET", path+"/events/"+matches.Items[0].ID, "events-only", nil, 200, &raw)
	if !strings.Contains(raw.Raw, "marker") || raw.AlertID != nil {
		t.Fatalf("unexpected event evidence: %+v", raw)
	}
	var projected page[eventRow]
	call("GET", path+"/events?view=records&q=investigation&actor=shared-actor", "events-only", nil, 200, &projected)
	if len(projected.Items) != len(matches.Items) {
		t.Fatalf("projected keyword search returned %d events", len(projected.Items))
	}
	for i, item := range projected.Items {
		if item.ID != matches.Items[i].ID || item.AlertID != nil || item.Event.Time != matches.Items[i].Event.Time {
			t.Fatalf("record projection changed search results or leaked alert access: %+v", item)
		}
	}
	recordPath := path + "/events/" + matches.Items[0].ID
	var detail eventEvidence
	var payload map[string]string
	call("GET", recordPath+"?view=summary", "events-only", nil, 200, &detail)
	call("GET", recordPath+"?view=raw", "events-only", nil, 200, &payload)
	call("GET", recordPath+"?view=raw", "writer", nil, 403, nil)
	if detail.ID != raw.ID || detail.Raw != "" || len(payload) != 1 || payload["raw"] != raw.Raw {
		t.Fatal("event detail and on-demand evidence do not match the full record")
	}
	call("GET", path+"/events?from=2020-01-01T00:00:00Z", "delegate", nil, 400, nil)

	call("POST", alertPath+"/case", "delegate", map[string]any{}, 403, nil)
	var opened caseRow
	call("POST", alertPath+"/case", "admin", map[string]any{}, 201, &opened)
	update := map[string]any{"status": "benign", "note": "Scoped analyst confirmed expected activity", "revision": 1}
	call("PATCH", path+"/cases/"+opened.ID, "delegate", update, 403, nil)
	call("PATCH", path+"/cases/"+opened.ID, "writer", update, 200, nil)
	call("PATCH", "tenants/"+b+"/cases/"+opened.ID, "writer", update, 403, nil)

	casePath := path + "/cases/" + opened.ID
	responsePath := casePath + "/responses"
	preview := func(playbook string) map[string]any {
		t.Helper()
		var result map[string]any
		call("POST", responsePath+"/preview", "admin", map[string]any{"playbook": playbook, "duration_minutes": 5}, 200, &result)
		delete(result, "effect")
		result["reason"] = "Validate approved defensive response"
		return result
	}
	hold := preview("hold_disposition")
	var history []responseRun
	call("GET", responsePath, "admin", nil, 200, &history)
	if len(history) != 0 {
		t.Fatal("dry run created a visible response")
	}
	var current caseRow
	call("GET", casePath, "admin", nil, 200, &current)
	if current.DispositionHeld || current.Revision != 2 {
		t.Fatal("dry run affected the case")
	}
	holdPath := responsePath + "/" + hold["id"].(string)
	hold["duration_minutes"] = 6
	call("POST", responsePath, "admin", hold, 409, nil)
	hold["duration_minutes"] = 5
	call("POST", responsePath, "admin", hold, 201, nil)
	call("POST", responsePath, "admin", hold, 200, nil)
	call("POST", holdPath+"/approve", "admin", map[string]any{}, 403, nil)
	call("POST", holdPath+"/approve", "delegate", map[string]any{}, 403, nil)
	call("POST", "tenants/"+b+"/cases/"+opened.ID+"/responses/"+hold["id"].(string)+"/approve", "reviewer", map[string]any{}, 403, nil)
	call("POST", holdPath+"/approve", "reviewer", map[string]any{}, 200, nil)
	call("POST", holdPath+"/approve", "reviewer", map[string]any{}, 200, nil)
	update["revision"] = 2
	update["status"] = "investigating"
	call("PATCH", casePath, "admin", update, 409, nil)
	call("POST", holdPath+"/rollback", "reviewer", map[string]any{}, 200, nil)
	call("PATCH", casePath, "admin", update, 200, nil)

	stale := preview("priority_review")
	call("POST", responsePath, "admin", stale, 201, nil)
	update["revision"] = 3
	update["status"] = "benign"
	call("PATCH", casePath, "admin", update, 200, nil)
	stalePath := responsePath + "/" + stale["id"].(string)
	call("POST", stalePath+"/approve", "reviewer", map[string]any{}, 409, nil)
	call("POST", stalePath+"/reject", "reviewer", map[string]any{}, 200, nil)

	priority := preview("priority_review")
	call("POST", responsePath, "admin", priority, 201, nil)
	priorityPath := responsePath + "/" + priority["id"].(string)
	call("POST", priorityPath+"/approve", "reviewer", map[string]any{}, 200, nil)
	call("GET", casePath, "admin", nil, 200, &current)
	if !current.PriorityReview {
		t.Fatal("approved priority response did not take effect")
	}
	// Advance this test fixture's deadline without waiting several minutes.
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE omnitrix.responses SET active_until=clock_timestamp()-interval '1 second'
            WHERE tenant=$1 AND id=$2`, a, priority["id"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.expireResponses(ctx, a); err != nil {
		t.Fatal(err)
	}
	call("GET", casePath, "admin", nil, 200, &current)
	if current.PriorityReview {
		t.Fatal("priority response remained effective after expiry")
	}

	var sequence authoredPlaybook
	call("POST", path+"/playbooks", "admin", map[string]any{
		"title": "Queued case review", "steps": []playbookStep{{Action: "priority_review", Minutes: 5}},
	}, 201, &sequence)
	queue := func() responseRun {
		t.Helper()
		var plan map[string]any
		call("POST", responsePath+"/preview", "admin", map[string]string{"authored_playbook_id": sequence.ID}, 200, &plan)
		delete(plan, "steps")
		delete(plan, "effect")
		plan["reason"] = "Verify the durable worker"
		call("POST", responsePath, "admin", plan, 201, nil)
		var queued responseRun
		approval := responsePath + "/" + plan["id"].(string) + "/approve"
		for range 2 {
			call("POST", approval, "reviewer", map[string]any{}, 200, &queued)
			if queued.State != "queued" || queued.QueuedAt == nil || queued.Until != nil {
				t.Fatalf("approval did not preserve a queued run: %+v", queued)
			}
		}
		return queued
	}
	queued := queue()
	call("GET", casePath, "admin", nil, 200, &current)
	if current.PriorityReview {
		t.Fatal("approval applied a case effect before the worker ran")
	}
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE omnitrix.cases SET revision=revision+1 WHERE tenant=$1 AND id=$2`, a, opened.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	worker := server{db: store{pool}, config: cfg}
	if processed, err := worker.executeQueuedResponse(ctx, b); err != nil || processed {
		t.Fatalf("foreign workspace claimed the run: %v, %v", processed, err)
	}
	if processed, err := worker.executeQueuedResponse(ctx, a); err != nil || !processed {
		t.Fatalf("worker did not consume the queued run: %v, %v", processed, err)
	}
	var staleRun responseRun
	call("POST", responsePath+"/"+queued.ID+"/approve", "reviewer", map[string]any{}, 200, &staleRun)
	if staleRun.State != "failed" || staleRun.Failure != "case_changed" {
		t.Fatalf("worker accepted a stale plan: %+v", staleRun)
	}
	queued = queue()
	type workerResult struct {
		processed bool
		err       error
	}
	results := make(chan workerResult, 2)
	for range 2 {
		go func() {
			processed, err := worker.executeQueuedResponse(ctx, a)
			results <- workerResult{processed, err}
		}()
	}
	executions := 0
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.processed {
			executions++
		}
	}
	call("GET", casePath, "admin", nil, 200, &current)
	if executions != 1 || !current.PriorityReview {
		t.Fatalf("expected exactly one worker to apply the response, got %d", executions)
	}
	call("POST", responsePath+"/"+queued.ID+"/rollback", "reviewer", map[string]any{}, 200, nil)
	call("GET", casePath, "admin", nil, 200, &current)
	if current.PriorityReview {
		t.Fatal("rolling back the queued execution left a case effect")
	}

	copilotPath := casePath + "/copilot"
	var snap *summarySnapshot
	call("GET", copilotPath, "admin", nil, 200, &snap)
	if snap != nil {
		t.Fatal("Copilot generated an unsolicited summary")
	}
	requestID := "ab4a6101-e582-410d-9ab7-80c5fe1b9313"
	request := map[string]string{"id": requestID}
	call("POST", copilotPath, "events-only", request, 403, nil)
	call("POST", "tenants/"+b+"/cases/"+opened.ID+"/copilot", "admin", request, 403, nil)
	call("POST", copilotPath, "admin", request, 201, &snap)
	if snap.ID != requestID || len(snap.Summary.Claims) != 3 || snap.Summary.Revision != current.Revision {
		t.Fatalf("unexpected evidence summary: %+v", snap)
	}
	claims := snap.Summary.Claims
	if claims[0].Citations[0].SourceID != "seed-failure" || claims[1].Citations[1].SourceID != "late" ||
		claims[2].Citations[1].SourceID != "previous" {
		t.Fatalf("unexpected citations: %+v", claims)
	}
	call("GET", path+"/events/"+claims[1].Citations[1].EventID, "admin", nil, 200, nil)
	call("POST", copilotPath, "admin", request, 200, nil)
	feedbackPath := copilotPath + "/" + requestID + "/feedback"
	feedback := copilotFeedback{Rating: "helpful", Comment: "Citations match the observed case evidence."}
	call("POST", feedbackPath, "delegate", feedback, 403, nil)
	call("POST", feedbackPath, "admin", feedback, 201, nil)
	call("POST", feedbackPath, "admin", feedback, 200, nil)
	call("POST", feedbackPath, "admin", copilotFeedback{Rating: "needs_review"}, 409, nil)
	call("GET", copilotPath, "admin", nil, 200, &snap)
	if snap.Feedback == nil || *snap.Feedback != feedback {
		t.Fatal("analyst feedback did not persist")
	}
	snap = nil
	call("GET", copilotPath, "delegate", nil, 200, &snap)
	if snap.Feedback != nil {
		t.Fatal("another analyst's private feedback was returned")
	}
	var afterCopilot caseRow
	call("GET", casePath, "admin", nil, 200, &afterCopilot)
	if !reflect.DeepEqual(current, afterCopilot) {
		t.Fatal("Copilot modified the case")
	}

	reportPath := path + "/compliance/reports"
	var report complianceReport
	call("POST", reportPath, "reviewer", map[string]any{"framework": "soc2", "days": 30}, 403, nil)
	call("POST", "tenants/"+b+"/compliance/reports", "admin", map[string]any{"framework": "soc2", "days": 30}, 403, nil)
	call("POST", reportPath, "admin", map[string]any{"framework": "invalid", "days": 7}, 400, nil)
	call("POST", reportPath, "admin", map[string]any{"framework": "soc2", "days": 91}, 400, nil)
	for _, framework := range []string{"soc2", "iso27001", "pcidss", "hipaa", "nistcsf"} {
		call("POST", reportPath, "admin", map[string]any{"framework": framework, "days": 30}, 200, &report)
		if report.Framework != framework || report.Edition == "" || report.Tenant != a || len(report.Sections) < 3 || len(report.Sections[0].Evidence) != 1 ||
			len(report.Sections[1].Evidence) != 1 || report.Sections[1].Evidence[0].ID != opened.ID || len(report.Sections[2].Evidence) == 0 {
			t.Fatalf("unexpected compliance report: %+v", report)
		}
		if report.Sections[0].Evidence[0].ID != claims[0].Citations[0].EventID {
			t.Fatal("report did not cite the originating event")
		}
		for _, section := range report.Sections {
			for _, ref := range section.Evidence {
				if ref.Href != evidenceHref(a, ref.Kind, ref.ID) {
					t.Fatalf("invalid evidence link: %+v", ref)
				}
			}
		}
	}
	logPath := path + "/compliance/audit"
	call("GET", logPath, "reviewer", nil, 403, nil)
	call("GET", "tenants/"+b+"/compliance/audit", "admin", nil, 403, nil)
	for _, suffix := range []string{"?days=91", "?after=invalid", "?action=%00", "?actor=" + strings.Repeat("a", 257)} {
		call("GET", logPath+suffix, "admin", nil, 400, nil)
	}
	var filtered page[complianceAuditRow]
	call("GET", logPath+"?action=compliance.report_generated&actor=user:admin", "admin", nil, 200, &filtered)
	if len(filtered.Items) != 5 {
		t.Fatalf("expected five report audit rows, got %d", len(filtered.Items))
	}
	for _, row := range filtered.Items {
		if row.Action != "compliance.report_generated" || row.Actor != "user:admin" {
			t.Fatal("incorrect audit filter")
		}
	}
	// Ties in timestamps must not repeat or omit rows across pages.
	for _, workspace := range []string{a, b} {
		if err := s.db.transaction(ctx, workspace, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.audit(tenant,created_at,actor,action,details)
        SELECT $1, statement_timestamp(),$1,'fixture.audit','{"private":"hidden"}'::jsonb FROM generate_series(1,27)`, workspace)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var auditFirst, auditSecond page[complianceAuditRow]
	call("GET", logPath+"?action=fixture.audit", "admin", nil, 200, &auditFirst)
	if len(auditFirst.Items) != 25 || auditFirst.Next == "" {
		t.Fatal("expected a full page and cursor")
	}
	call("GET", logPath+"?action=fixture.audit&after="+auditFirst.Next, "admin", nil, 200, &auditSecond)
	if len(auditSecond.Items) != 2 || auditSecond.Next != "" {
		t.Fatal("unexpected final audit page")
	}
	seenAudit := map[string]bool{}
	for _, row := range append(auditFirst.Items, auditSecond.Items...) {
		if row.Actor != a || seenAudit[row.ID] {
			t.Fatal("foreign or duplicate audit row")
		}
		seenAudit[row.ID] = true
	}
	auditRef := report.Sections[2].Evidence[0]
	auditPath := path + "/compliance/audit/" + auditRef.ID
	call("GET", auditPath, "reviewer", nil, 403, nil)
	var record complianceAuditRow
	call("GET", auditPath, "admin", nil, 200, &record)
	if record.ID != auditRef.ID || record.Action != auditRef.Label {
		t.Fatalf("unexpected audit evidence: %+v", record)
	}

	// Two worker replicas may see the same expired case. Only one can record the escalation.
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE omnitrix.cases SET status='open',resolved_at=NULL,
			assigned_to='admin',sla_deadline=statement_timestamp()-interval '1 second'
			WHERE tenant=$1 AND id=$2`, a, opened.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	workers := make(chan error, 2)
	for range 2 {
		go func() { workers <- s.escalateCases(ctx, a) }()
	}
	for range 2 {
		if err := <-workers; err != nil {
			t.Fatal(err)
		}
	}
	var inbox page[caseNotification]
	call("GET", path+"/notifications", "admin", nil, 200, &inbox)
	if len(inbox.Items) != 1 || inbox.Items[0].CaseID != opened.ID || inbox.Items[0].Kind != "sla_breached" {
		t.Fatalf("expected one SLA notification after competing workers: %+v", inbox)
	}
	call("POST", path+"/notifications/"+inbox.Items[0].ID+"/read", "reviewer", struct{}{}, 404, nil)
	call("GET", path+"/notifications", "delegate", nil, 403, nil)

	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_notifications (tenant,recipient,case_id,kind,read_at)
			SELECT $1,'admin',$2,'assigned',statement_timestamp() FROM generate_series(1,$3::int)`,
			a, opened.ID, pageSize+1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var unread, assignments page[caseNotification]
	call("GET", path+"/notifications?state=unread&kind=sla_breached", "admin", nil, 200, &unread)
	if len(unread.Items) != 1 || unread.Items[0].ID != inbox.Items[0].ID {
		t.Fatal("SLA filter must find the unread record beyond the unfiltered first page")
	}
	call("GET", path+"/notifications?kind=assigned", "admin", nil, 200, &assignments)
	if len(assignments.Items) != pageSize || assignments.Next == "" {
		t.Fatal("assignment filter did not paginate")
	}
	call("GET", path+"/notifications?kind=assigned&after="+assignments.Next, "admin", nil, 200, &assignments)
	if len(assignments.Items) != 1 {
		t.Fatal("assignment cursor did not preserve the filter")
	}
	notificationIDs := make(map[string]bool)
	nextNotification := ""
	for _, size := range []int{20, 20, 11} {
		var notificationPage page[caseNotification]
		call("GET", path+"/notifications?kind=assigned&limit=20&after="+nextNotification, "admin", nil, 200, &notificationPage)
		if len(notificationPage.Items) != size || (notificationPage.Next != "") != (size == 20) {
			t.Fatalf("wrong assignment page size or cursor: %d, %q", len(notificationPage.Items), notificationPage.Next)
		}
		for _, item := range notificationPage.Items {
			if notificationIDs[item.ID] || item.Kind != "assigned" || item.ReadAt == nil {
				t.Fatalf("unexpected assignment on the filtered page: %+v", item)
			}
			notificationIDs[item.ID] = true
		}
		nextNotification = notificationPage.Next
	}
	call("GET", path+"/notifications?limit=51", "admin", nil, 400, nil)
	var reviewerPage page[caseNotification]
	call("GET", path+"/notifications?kind=assigned&limit=20", "reviewer", nil, 200, &reviewerPage)
	if len(reviewerPage.Items) != 0 || reviewerPage.Next != "" {
		t.Fatal("another recipient's assignment page was visible")
	}
	var inboxCounts map[string]int
	call("GET", path+"/notifications/summary", "admin", nil, 200, &inboxCounts)
	if inboxCounts["total"] != 1 || inboxCounts["sla_breached"] != 1 || inboxCounts["assigned"] != 0 {
		t.Fatalf("unexpected unread totals: %+v", inboxCounts)
	}
	call("GET", path+"/notifications/summary", "reviewer", nil, 200, &inboxCounts)
	if inboxCounts["total"] != 0 {
		t.Fatal("another recipient's unread counts were visible")
	}
	call("GET", path+"/notifications/summary", "delegate", nil, 403, nil)
	call("GET", path+"/notifications?state=invalid", "admin", nil, 400, nil)
	call("POST", path+"/notifications/"+inbox.Items[0].ID+"/read", "admin", struct{}{}, 200, nil)
	call("GET", path+"/notifications?state=unread", "admin", nil, 200, &unread)
	call("GET", path+"/notifications/summary", "admin", nil, 200, &inboxCounts)
	if inboxCounts["total"] != 0 {
		t.Fatal("marked notification is still counted as unread")
	}
	if len(unread.Items) != 0 {
		t.Fatal("marked notification still appears in unread")
	}

	if auditDSN := os.Getenv("OMNITRIX_TEST_ARCHIVE_DATABASE"); auditDSN != "" {
		archive, err := pgxpool.New(ctx, auditDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer archive.Close()
		var foreignEvidence string
		if err := archive.QueryRow(ctx, `SELECT evidence_id::text FROM omnitrix.audit WHERE tenant=$1 LIMIT 1`, b).Scan(&foreignEvidence); err != nil {
			t.Fatal(err)
		}
		call("GET", path+"/compliance/audit/"+foreignEvidence, "admin", nil, 404, nil)

		var executed, rolledBack int
		if err := archive.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='response.executed'),
            count(*) FILTER (WHERE action='response.rolled_back') FROM omnitrix.audit WHERE tenant=$1`, a).Scan(&executed, &rolledBack); err != nil || executed != 3 || rolledBack != 3 {
			t.Fatalf("unexpected response audit counts: %d %d %v", executed, rolledBack, err)
		}
		var summaries, ratings int
		err = archive.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='copilot.summary_created'),
            count(*) FILTER (WHERE action='copilot.feedback_recorded')
            FROM omnitrix.audit WHERE tenant=$1`, a).Scan(&summaries, &ratings)
		if err != nil || summaries != 1 || ratings != 1 {
			t.Fatalf("unexpected Copilot audit counts: %d, %d, %v", summaries, ratings, err)
		}

		var attempts, mutations, escalations int
		err = archive.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='mssp.access'),
			count(*) FILTER (WHERE action='case.updated' AND actor='mssp:partner:writer'),
			count(*) FILTER (WHERE action='case.sla_escalated')
			FROM omnitrix.audit WHERE tenant=$1`, a).Scan(&attempts, &mutations, &escalations)
		if err != nil || attempts == 0 || mutations != 1 || escalations != 1 {
			t.Fatalf("delegated attribution or escalation audit missing: %d, %d, %d, %v", attempts, mutations, escalations, err)
		}
	}
	timelinePath := casePath + "/timeline"
	call("GET", timelinePath+"?after=invalid", "admin", nil, 400, nil)
	call("POST", timelinePath, "delegate", map[string]string{"kind": "note", "note": "read-only test"}, 403, nil)
	call("POST", timelinePath, "writer", map[string]string{"kind": "alert", "id": alerts.Items[0].ID}, 403, nil)
	call("POST", timelinePath, "admin", map[string]string{"kind": "note", "note": "Timeline analyst observation"}, 201, nil)
	call("POST", timelinePath, "admin", map[string]string{"kind": "event", "id": related.Related[0].ID}, 201, nil)
	var foreignID string
	if err := s.db.transaction(ctx, b, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM omnitrix.events WHERE tenant=$1 LIMIT 1", b).Scan(&foreignID)
	}); err != nil {
		t.Fatal(err)
	}
	call("POST", timelinePath, "admin", map[string]string{"kind": "event", "id": foreignID}, 404, nil)
	intake(tokenA, []map[string]any{fixture("supplemental-alert", "another-actor", now, 2)}, "accepted")
	if _, err := s.db.process(ctx, a, rules); err != nil {
		t.Fatal(err)
	}
	var allAlerts page[alertRow]
	call("GET", path+"/alerts", "admin", nil, 200, &allAlerts)
	var supplemental string
	for _, alert := range allAlerts.Items {
		if alert.ID != alerts.Items[0].ID {
			supplemental = alert.ID
		}
	}
	if supplemental == "" {
		t.Fatal("supplemental alert was not detected")
	}
	for _, code := range []int{201, 200} {
		call("POST", timelinePath, "admin", map[string]string{"kind": "alert", "id": supplemental}, code, nil)
	}
	snap = nil
	call("GET", copilotPath, "admin", nil, 200, &snap)
	if snap == nil || !snap.EvidenceChanged {
		t.Fatalf("summary did not flag newly linked evidence: %+v", snap)
	}
	snap = nil
	call("POST", copilotPath, "admin", map[string]string{"id": "e0c42476-661a-4d10-98a9-70a296bc5632"}, 201, &snap)
	if snap.EvidenceChanged || snap.Summary.LinkedCount != 2 {
		t.Fatalf("summary did not capture current case evidence: %+v", snap)
	}
	var linkedClaim bool
	for _, claim := range snap.Summary.Claims {
		for _, cite := range claim.Citations {
			if cite.SourceID == "supplemental-alert" {
				linkedClaim = strings.Contains(claim.Text, "alert linked to this case")
			}
		}
	}
	if !linkedClaim {
		t.Fatalf("summary omitted the independently linked alert: %+v", snap.Summary.Claims)
	}
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity)
			SELECT tenant,event_id,gen_random_uuid(),1,'Second rule for the same event','medium'
			FROM omnitrix.alerts WHERE tenant=$1 AND id=$2`, a, supplemental)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, framework := range []string{"soc2", "iso27001", "pcidss", "hipaa", "nistcsf"} {
		var evidence complianceReport
		call("POST", path+"/compliance/reports", "admin", map[string]any{"framework": framework, "days": 1}, 200, &evidence)
		events := map[string]bool{}
		for _, section := range evidence.Sections {
			for _, ref := range section.Evidence {
				if ref.Kind != "event" {
					continue
				}
				if events[ref.ID] {
					t.Fatalf("%s repeated event %s in monitoring evidence", framework, ref.ID)
				}
				events[ref.ID] = true
			}
		}
		if len(events) < 2 {
			t.Fatalf("%s omitted expected monitoring evidence: %+v", framework, evidence)
		}
	}
	var timeline page[caseActivityEntry]
	call("GET", timelinePath, "writer", nil, 200, &timeline)
	for _, item := range timeline.Items {
		if item.Detail.AlertID != nil || item.Detail.EventID != nil || item.Kind == "alert_linked" || item.Kind == "event_linked" ||
			strings.HasPrefix(item.Kind, "integration.") {
			t.Fatalf("timeline disclosed restricted activity: %+v", item)
		}
	}
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity(tenant,case_id,kind,actor,note,created_at)
			SELECT $1,$2,'note','user:admin','pagination fixture',statement_timestamp() FROM generate_series(1,55)`, a, opened.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	kinds := map[string]int{}
	cursor := ""
	for {
		var batch page[caseActivityEntry]
		call("GET", timelinePath+"?after="+cursor, "admin", nil, 200, &batch)
		for _, item := range batch.Items {
			if seen[item.ID] {
				t.Fatalf("duplicate activity across pages: %s", item.ID)
			}
			seen[item.ID] = true
			kinds[item.Kind]++
		}
		if batch.Next == "" {
			break
		}
		cursor = batch.Next
	}
	if kinds["note"] != 56 || kinds["alert_linked"] != 1 || kinds["event_linked"] != 1 ||
		kinds["case.opened"] != 1 || kinds["case.sla_escalated"] != 1 || kinds["response.rolled_back"] != 3 ||
		kinds["response.queued"] != 2 || kinds["disposition_note"] != 1 {
		t.Fatalf("incomplete case timeline: %+v", kinds)
	}

}
