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

	"github.com/HarisaranS/Omnitrix/internal/sentinel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSentinelOutage(t *testing.T) {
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
	const customer = "/subscriptions/aaaaaaaa-0000-4000-8000-000000000001/resourcegroups/soc/providers/microsoft.operationalinsights/workspaces/workspace-a"
	const foreignCustomer = "/subscriptions/aaaaaaaa-0000-4000-8000-000000000001/resourcegroups/soc/providers/microsoft.operationalinsights/workspaces/workspace-b"
	const token = "test-sentinel-workspace-collector-token"
	tenant := fmt.Sprintf("sentinel-test-%d", time.Now().UnixNano())
	s := server{db: store{db}, config: configuration{Tenants: []string{tenant}, byDigest: map[[sha256.Size]byte]collector{
		sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "sentinel", SentinelWorkspace: customer},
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
	const path = customer + "/providers/Microsoft.SecurityInsights/incidents"
	const incidentID = "00000000-0000-4000-8000-000000000001"
	now := time.Now().UTC().Truncate(time.Second)
	var updated atomic.Bool
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.URL.Query().Get("api-version") != "2025-09-01" {
			t.Error("unexpected ARM request")
		}
		next := ""
		id, status := incidentID, "New"
		modified := now.Add(-10 * time.Minute)
		if r.URL.Query().Get("$skipToken") == "" {
			if r.URL.Query().Get("$filter") == "" {
				t.Error("missing modification window")
			}
			nextPath := path
			if foreign.Load() {
				nextPath = strings.Replace(path, customer, foreignCustomer, 1)
			}
			next = "https://" + r.Host + nextPath + "?api-version=2025-09-01&$skipToken=next"
			if updated.Load() {
				status = "Active"
				modified = now.Add(-9 * time.Minute)
			}
		} else {
			id = "00000000-0000-4000-8000-000000000002"
		}
		fmt.Fprintf(w, `{"value":[{"id":%q,"name":%q,"properties":{"title":"Sentinel fixture","severity":"High","status":%q,
		"createdTimeUtc":%q,"lastModifiedTimeUtc":%q,"description":"not retained"}}],"nextLink":%q}`,
			path+"/"+id, id, status, now.Add(-11*time.Minute).Format(time.RFC3339), modified.Format(time.RFC3339), next)
	}))
	defer provider.Close()
	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	conn := sentinel.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest, Workspace: customer, Token: token}
	state := t.TempDir()
	if err := sentinel.Collect(ctx, conn, state, now); err == nil {
		t.Fatal("lost intake responses must keep the window pending")
	}
	files, _ := filepath.Glob(filepath.Join(state, "sentinel-*"))
	var cursorFile string
	for _, p := range files {
		if !strings.HasSuffix(p, ".lock") {
			cursorFile = p
		}
	}
	before, err := os.ReadFile(cursorFile)
	if err != nil || strings.TrimSpace(string(before)) != now.Add(-65*time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("checkpoint advanced while intake was unavailable: %q %v", before, err)
	}
	drop.Store(false)
	foreign.Store(true)
	if err := sentinel.Collect(ctx, conn, state, now); err == nil || err.Error() != "sentinel_scope" {
		t.Fatalf("foreign pagination link was not rejected: %v", err)
	}
	after, _ := os.ReadFile(cursorFile)
	if string(before) != string(after) {
		t.Fatal("checkpoint advanced on foreign pagination link")
	}
	foreign.Store(false)
	for range 2 {
		if err := sentinel.Collect(ctx, conn, state, now); err != nil {
			t.Fatal(err)
		}
	}
	updated.Store(true)
	if err := sentinel.Collect(ctx, conn, state, now); err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 3 {
		t.Fatalf("processed %d events: %v", n, err)
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var alerts, events int
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM omnitrix.alerts WHERE title='Microsoft Sentinel incident' AND severity='high'),
   (SELECT count(*) FROM omnitrix.events WHERE source='sentinel' AND normalized->'sentinel_incident'->>'workspace'=$1
   AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, customer).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 3 scoped events and 2 alerts, got %d and %d", events, alerts)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Bypass the connector to test server-side workspace authorization.
	batch, err := prepareIntake([]json.RawMessage{json.RawMessage(fmt.Sprintf(`{"id":"sentinel-foreign","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":2004,"activity_id":1,"status_id":0,"sentinel_incident":{"workspace":%q}}}`, foreignCustomer))},
		collector{SentinelWorkspace: customer})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("wrong workspace accepted: %+v %v", batch.results, err)
	}
}
