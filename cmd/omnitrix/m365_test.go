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

	"github.com/HarisaranS/Omnitrix/internal/m365"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestM365Outage(t *testing.T) {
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
	const microsoftTenant = "b1234567-1234-4321-abcd-012345678901"
	const foreignTenant = "c1234567-1234-4321-abcd-012345678901"
	const token = "test-m365-workspace-collector-token"
	tenant := fmt.Sprintf("m365-test-%d", time.Now().UnixNano())
	s := server{db: store{db}, config: configuration{Tenants: []string{tenant}, byDigest: map[[sha256.Size]byte]collector{
		sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "m365", M365Tenant: microsoftTenant},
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
	const root = "/api/v1.0/" + microsoftTenant + "/activity/feed/"
	const feed = "Audit.AzureActiveDirectory"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, root) || r.URL.Query().Get("PublisherIdentifier") != microsoftTenant {
			t.Error("unexpected provider scope")
		}
		base := "https://" + r.Host + root
		switch r.URL.Path {
		case root + "subscriptions/content":
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("NextPageUri", base+"subscriptions/content?page=2")
				fmt.Fprintf(w, `[{"contentType":%q,"contentUri":%q}]`, feed, base+"audit/one")
			} else {
				fmt.Fprintf(w, `[{"contentType":%q,"contentUri":%q}]`, feed, base+"audit/two")
			}
		case root + "audit/one", root + "audit/two":
			org := microsoftTenant
			if foreign.Load() {
				org = foreignTenant
			}
			id := "a1234567-1234-4321-abcd-012345678901"
			if strings.HasSuffix(r.URL.Path, "two") {
				id = "d1234567-1234-4321-abcd-012345678901"
			}
			fmt.Fprintf(w, `[{"Id":%q,"OrganizationId":%q,"CreationTime":"2026-01-01T12:00:00","Workload":"AzureActiveDirectory","UserId":"analyst@example.test","Operation":"UserLoginFailed","AuditData":"not forwarded"}]`, id, org)
		default:
			w.WriteHeader(404)
		}
	}))
	defer provider.Close()
	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	conn := m365.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest, Tenant: microsoftTenant, Publisher: microsoftTenant, Feed: feed, Token: token}
	state := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	if err := m365.Collect(ctx, conn, state, now); err == nil {
		t.Fatal("lost intake responses must keep the window pending")
	}
	files, _ := filepath.Glob(filepath.Join(state, "m365-*"))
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
	if err := m365.Collect(ctx, conn, state, now); err == nil || err.Error() != "m365_tenant" {
		t.Fatalf("foreign audit record was not rejected: %v", err)
	}
	after, _ := os.ReadFile(cursorFile)
	if string(before) != string(after) {
		t.Fatal("checkpoint advanced on foreign audit record")
	}
	foreign.Store(false)
	for range 2 {
		if err := m365.Collect(ctx, conn, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.events WHERE source='m365' AND normalized->>'m365_tenant_id'=$1
   AND convert_from(raw,'UTF8') NOT LIKE '%AuditData%')`, microsoftTenant).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 2) {
			return fmt.Errorf("expected 2 scoped events and alerts, got %d and %d", events, alerts)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Server-side binding also rejects a correctly authenticated but misrouted event.
	batch, err := prepareIntake([]json.RawMessage{json.RawMessage(fmt.Sprintf(`{"id":"m365-foreign","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2,"m365_tenant_id":%q}}`, foreignTenant))}, collector{M365Tenant: microsoftTenant})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("wrong tenant accepted: %+v %v", batch.results, err)
	}
}
