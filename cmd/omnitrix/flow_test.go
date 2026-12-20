package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

func TestRuleSubset(t *testing.T) {
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	decode := func(input string) normalizedEvent {
		t.Helper()
		var event normalizedEvent
		if err := decodeStrict(strings.NewReader(input), &event); err != nil {
			t.Fatal(err)
		}
		return event
	}
	matched := decode(`{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2}`)
	success := decode(`{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":1}`)
	missing := decode(`{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1}`)
	var failedSignIn *rule
	for i := range rules {
		if rules[i].Title == "Failed sign-in" {
			failedSignIn = &rules[i]
			break
		}
	}
	if failedSignIn == nil || !matched.valid() || !success.valid() || missing.valid() ||
		!failedSignIn.matches(matched) || failedSignIn.matches(success) {
		t.Fatal("unexpected rule or schema result")
	}
	data, err := os.ReadFile("../../rules/failed-sign-in.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		strings.ReplaceAll(string(data), "status_id:", "status_id|contains:"),
		strings.ReplaceAll(string(data), "condition: selection", "condition: all of them"),
		strings.ReplaceAll(string(data), "activity_id: 1", "activity_id: null"),
		strings.ReplaceAll(string(data), "activity_id: 1", "activity_id: 1.5"),
		string(data) + "---\n" + string(data),
	} {
		if _, err := parseRule([]byte(input), 1); err == nil {
			t.Fatal("unsupported Sigma syntax was accepted")
		}
	}
}

func TestTenantFlow(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	connect := func() *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := (store{pool}).validateRole(ctx); err != nil {
			pool.Close()
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	a := fmt.Sprintf("test-a-%d", time.Now().UnixNano())
	b := strings.Replace(a, "-a-", "-b-", 1)
	tokenA := "integration-collector-credential-a"
	tokenB := "integration-collector-credential-b"
	digest := func(token string) string {
		sum := sha256.Sum256([]byte(token))
		return hex.EncodeToString(sum[:])
	}
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{
		"tenants":[%q,%q],
		"collectors":[{"tenant":%q,"source":"identity","sha256":%q},{"tenant":%q,"source":"identity","sha256":%q}],
		"memberships":[{"subject":"alice","tenant":%q,"role":"analyst"},{"subject":"bob","tenant":%q,"role":"analyst"},
		{"subject":"reader","tenant":%q,"role":"viewer"}]
	}`, a, b, a, digest(tokenA), b, digest(tokenB), a, b, a)))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	s := server{db: store{connect()}, config: cfg, proxySecret: "integration-proxy-secret-for-tests"}
	start := func() *httptest.Server { return httptest.NewServer(s.routes(http.NotFoundHandler())) }
	httpServer := start()
	t.Cleanup(func() { httpServer.Close() })
	request := func(method, path, token, subject, body string, expected int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, httpServer.URL+"/api/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if subject != "" {
			req.Header.Set("X-Omnitrix-Subject", strings.TrimPrefix(subject, "!"))
			if !strings.HasPrefix(subject, "!") {
				req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
			}
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Omnitrix-Request", "analyst-console")
		}
		resp, err := httpServer.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var result json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != expected {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.StatusCode, expected, result)
		}
		return result
	}
	one := `{"id":"shared","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2,"message":"failed"},"raw":{"origin":"fixture"}}`
	other := strings.ReplaceAll(one, "fixture", "other")
	success := strings.Replace(strings.Replace(one, "shared", "success", 1), `"status_id":2`, `"status_id":1`, 1)
	mixed := `{"records":[` + one + "," + success + `,{"id":"invalid"}]}`
	submit := func(token, body string, expected ...string) {
		t.Helper()
		data := request("POST", "ingest/events", token, "", body, http.StatusOK)
		var results []intakeResult
		if err := json.Unmarshal(data, &results); err != nil {
			t.Fatal(err)
		}
		var actual []string
		for _, result := range results {
			actual = append(actual, result.Status)
		}
		if !reflect.DeepEqual(actual, expected) {
			t.Fatalf("intake results got %v, want %v", actual, expected)
		}
	}
	pathA := "tenants/" + a
	pathB := "tenants/" + b
	request("POST", "ingest/events", "", "", mixed, http.StatusUnauthorized)
	request("GET", "session", "", "!alice", "", http.StatusUnauthorized)
	request("GET", "session", "", "alice", "", http.StatusOK)
	submit(tokenA, mixed, "accepted", "accepted", "invalid")
	submit(tokenA, mixed, "duplicate", "duplicate", "invalid")
	submit(tokenA, `{"records":[`+other+`]}`, "conflict")
	submit(tokenB, `{"records":[`+other+`]}`, "accepted")

	// Disconnect a worker with uncommitted progress. Its changes must roll back.
	interrupted, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer interrupted.Close(ctx)
	tx, err := interrupted.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('omnitrix.tenant', $1, true)", a); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE omnitrix.events SET processed_at = clock_timestamp() WHERE tenant = $1", a); err != nil {
		t.Fatal(err)
	}
	if err := interrupted.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// Close intake and its connections before a different worker reads the committed backlog.
	httpServer.Close()
	s.db.pool.Close()
	s.db = store{connect()}
	httpServer = start()
	for tenant, expected := range map[string]int{a: 2, b: 1} {
		processed, err := s.db.process(ctx, tenant, rules)
		if err != nil || processed != expected {
			t.Fatalf("process %s: got %d, want %d, err=%v", tenant, processed, expected, err)
		}
	}
	// A replay of already-processed events must preserve alert uniqueness.
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE omnitrix.events SET processed_at = NULL WHERE tenant = $1", a)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if processed, err := s.db.process(ctx, a, rules); err != nil || processed != 2 {
		t.Fatalf("replay: got %d, err=%v", processed, err)
	}
	readQueue := func(path, subject string) alertRow {
		t.Helper()
		var queue page[alertRow]
		if err := json.Unmarshal(request("GET", path+"/alerts", "", subject, "", http.StatusOK), &queue); err != nil {
			t.Fatal(err)
		}
		if len(queue.Items) != 1 || queue.Items[0].RuleVersion != 1 {
			t.Fatalf("unexpected alerts: %+v", queue)
		}
		return queue.Items[0]
	}
	alertA, alertB := readQueue(pathA, "alice"), readQueue(pathB, "bob")
	request("GET", pathB+"/alerts", "", "alice", "", http.StatusForbidden)
	request("GET", pathA+"/alerts/"+alertB.ID, "", "alice", "", http.StatusNotFound)
	alertPath := pathA + "/alerts/" + alertA.ID
	var detail alertDetail
	if err := json.Unmarshal(request("GET", alertPath, "", "alice", "", http.StatusOK), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.SourceID != "shared" || detail.Raw != `{"origin":"fixture"}` {
		t.Fatalf("unexpected evidence: %+v", detail)
	}
	request("POST", alertPath+"/case", "", "reader", "{}", http.StatusForbidden)
	var opened caseRow
	if err := json.Unmarshal(request("POST", alertPath+"/case", "", "alice", "{}", http.StatusCreated), &opened); err != nil {
		t.Fatal(err)
	}
	var retry caseRow
	if err := json.Unmarshal(request("POST", alertPath+"/case", "", "alice", "{}", http.StatusOK), &retry); err != nil || retry.ID != opened.ID {
		t.Fatalf("opening a case twice returned a different case: %+v, %v", retry, err)
	}
	casePath := pathA + "/cases/" + opened.ID
	update := `{"status":"benign","note":"Analyst verified expected activity.","revision":1}`
	request("PATCH", casePath, "", "alice", update, http.StatusOK)
	request("PATCH", casePath, "", "alice", update, http.StatusConflict)
	request("GET", pathB+"/cases/"+opened.ID, "", "bob", "", http.StatusNotFound)
	var cases page[caseRow]
	if err := json.Unmarshal(request("GET", pathA+"/cases", "", "reader", "", http.StatusOK), &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Items) != 1 || cases.Items[0].Status != "benign" || cases.Items[0].Revision != 2 {
		t.Fatalf("unexpected case list: %+v", cases)
	}

	var count int
	if err := s.db.pool.QueryRow(ctx, "SELECT count(*) FROM omnitrix.events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("unscoped database access: count=%d err=%v", count, err)
	}
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM omnitrix.events WHERE tenant = $1", b).Scan(&count)
	}); err != nil || count != 0 {
		t.Fatalf("RLS exposed another tenant's events: count=%d err=%v", count, err)
	}
	if err := s.db.transaction(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO omnitrix.audit (tenant, actor, action, details) VALUES ($1,'test','test','{}')", b)
		return err
	}); err == nil {
		t.Fatal("RLS allowed a cross-tenant write")
	}
}
