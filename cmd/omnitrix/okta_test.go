package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/oktalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOktaOutage(t *testing.T) {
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
	const customer = "example.com"
	const foreignCustomer = "foreign.example.com"
	const token = "test-okta-workspace-collector-token"
	tenant := fmt.Sprintf("okta-test-%d", time.Now().UnixNano())
	s := server{db: store{db}, config: configuration{Tenants: []string{tenant}, byDigest: map[[sha256.Size]byte]collector{
		sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "okta", OktaOrg: customer},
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
	const path = "/api/v1/logs"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.Header.Get("Authorization") != "SSWS fixture-read-token" {
			t.Error("unexpected Okta request")
		}
		id := "00000000-0000-4000-8000-000000000001"
		extra := ""
		if r.URL.Query().Get("after") == "" {
			if r.URL.Query().Get("since") == "" || r.URL.Query().Get("until") == "" {
				t.Error("missing bounded window")
			}
			site := customer
			if foreign.Load() {
				site = foreignCustomer
			}
			w.Header().Set("Link", "<https://"+site+path+"?after=next>; rel=\"next\"")
		} else {
			id = "00000000-0000-4000-8000-000000000002"
			extra = `,{"uuid":"00000000-0000-4000-8000-000000000003","published":"2026-01-01T12:00:00Z","eventType":"user.session.start","outcome":{"result":"SUCCESS"}}`
		}
		fmt.Fprintf(w, `[{"uuid":%q,"published":"2026-01-01T12:00:00Z","eventType":"user.session.start",
			"actor":{"alternateId":"analyst@example.test"},"outcome":{"result":"FAILURE"},"debugContext":"omitted"}%s]`, id, extra)
	}))
	defer provider.Close()
	origin, _ := url.Parse("https://" + customer)
	dest, _ := url.Parse(intake.URL)
	dest.Path = "/api/v1/ingest/events"
	api := provider.Client()
	transport := api.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{}
		return dialer.DialContext(ctx, network, provider.Listener.Addr().String())
	}
	api = &http.Client{Transport: transport}
	conn := oktalog.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest, APIToken: "fixture-read-token", Token: token}
	state := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	if err := oktalog.Collect(ctx, conn, state, now); err == nil {
		t.Fatal("lost intake responses must keep the window pending")
	}
	files, _ := filepath.Glob(filepath.Join(state, "okta-*"))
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
	if err := oktalog.Collect(ctx, conn, state, now); err == nil || err.Error() != "okta_response" {
		t.Fatalf("foreign pagination link was not rejected: %v", err)
	}
	after, _ := os.ReadFile(cursorFile)
	if string(before) != string(after) {
		t.Fatal("checkpoint advanced on foreign pagination link")
	}
	foreign.Store(false)
	for range 2 {
		if err := oktalog.Collect(ctx, conn, state, now); err != nil {
			t.Fatal(err)
		}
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
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM omnitrix.alerts WHERE title='Failed sign-in'),
   (SELECT count(*) FROM omnitrix.events WHERE source='okta' AND normalized->>'okta_org'=$1
   AND convert_from(raw,'UTF8') NOT LIKE '%debugContext%')`, customer).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 3 scoped events and 2 alerts, got %d and %d", events, alerts)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Server-side binding also rejects a correctly authenticated but misrouted event.
	batch, err := prepareIntake([]json.RawMessage{json.RawMessage(fmt.Sprintf(`{"id":"okta-foreign","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":2,"okta_org":%q}}`, foreignCustomer))}, collector{OktaOrg: customer})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("wrong tenant accepted: %+v %v", batch.results, err)
	}
}
