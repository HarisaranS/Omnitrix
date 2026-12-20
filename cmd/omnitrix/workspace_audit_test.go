package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/workspaceaudit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWorkspaceAuditOutage(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const customer = "C012test"
	const foreignCustomer = "C099test"
	const token = "test-gws-workspace-collector-token"
	tenant := fmt.Sprintf("gws-test-%d", time.Now().UnixNano())
	s := server{db: store{db}, config: configuration{Tenants: []string{tenant}, byDigest: map[[sha256.Size]byte]collector{
		sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "gws", WorkspaceCustomer: customer},
	}}}
	mux := s.routes(http.NotFoundHandler())
	var drop, foreign atomic.Bool
	drop.Store(true)
	intake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ingest/events" || !drop.Load() {
			mux.ServeHTTP(w, r)
			return
		}
		result := httptest.NewRecorder()
		mux.ServeHTTP(result, r)
		if result.Code != 200 {
			t.Errorf("intake rejected fixture: %s", result.Body.String())
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer intake.Close()
	const path = "/admin/reports/v1/activity/users/all/applications/login"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.URL.Query().Get("customerId") != customer ||
			r.URL.Query().Get("startTime") == "" || r.URL.Query().Get("endTime") == "" {
			t.Error("unexpected provider scope")
		}
		org := customer
		if foreign.Load() {
			org = foreignCustomer
		}
		qualifier, next := "1", `,"nextPageToken":"next"`
		if r.URL.Query().Get("pageToken") == "next" {
			qualifier, next = "2", ""
		}
		fmt.Fprintf(w, `{"kind":"reports#activities","items":[{"id":{"customerId":%q,"applicationName":"login",
			"time":"2026-01-01T12:00:00Z","uniqueQualifier":%q},"actor":{"email":"analyst@example.test"},
			"events":[{"name":"login_failure","sensitiveParameters":[{"value":"not forwarded"}]}]}]%s}`,
			org, qualifier, next)
	}))
	defer provider.Close()
	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	conn := workspaceaudit.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest, Customer: customer, App: "login", Token: token}
	state := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	if err := workspaceaudit.Collect(ctx, conn, state, now); err == nil {
		t.Fatal("lost intake responses must keep the window pending")
	}
	files, _ := filepath.Glob(filepath.Join(state, "gws-*"))
	var cursorFile string
	for _, p := range files {
		if !strings.HasSuffix(p, ".lock") {
			cursorFile = p
		}
	}
	before, err := os.ReadFile(cursorFile)
	if err != nil || strings.TrimSpace(string(before)) != now.Add(-75*time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("checkpoint advanced while intake was unavailable: %q %v", before, err)
	}
	drop.Store(false)
	foreign.Store(true)
	if err := workspaceaudit.Collect(ctx, conn, state, now); err == nil || err.Error() != "gws_scope" {
		t.Fatalf("foreign audit record was not rejected: %v", err)
	}
	after, _ := os.ReadFile(cursorFile)
	if string(before) != string(after) {
		t.Fatal("checkpoint advanced on foreign audit record")
	}
	foreign.Store(false)
	for range 2 {
		if err := workspaceaudit.Collect(ctx, conn, state, now); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 2 {
		t.Fatalf("processed %d events: %v", n, err)
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var alerts, events int
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM omnitrix.alerts WHERE title='Failed sign-in'),
   (SELECT count(*) FROM omnitrix.events WHERE source='gws' AND normalized->>'workspace_customer_id'=$1
   AND convert_from(raw,'UTF8') NOT LIKE '%sensitiveParameters%')`, customer).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 2) {
			return fmt.Errorf("expected 2 scoped events and alerts, got %d and %d", events, alerts)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Server-side binding also rejects a correctly authenticated but misrouted event.
	batch, err := prepareIntake([]json.RawMessage{json.RawMessage(fmt.Sprintf(`{"id":"gws-foreign","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2,"workspace_customer_id":%q}}`, foreignCustomer))}, collector{WorkspaceCustomer: customer})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("wrong tenant accepted: %+v %v", batch.results, err)
	}
}
