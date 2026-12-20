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

	"github.com/HarisaranS/Omnitrix/internal/falcon"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestFalconOutage(t *testing.T) {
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

	const cid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const foreignCID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const token = "test-falcon-workspace-collector-token"
	tenant := fmt.Sprintf("falcon-test-%d", time.Now().UnixNano())
	s := server{db: store{db}, config: configuration{Tenants: []string{tenant}, byDigest: map[[sha256.Size]byte]collector{
		sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "falcon", FalconCID: cid},
	}}}
	mux := s.routes(http.NotFoundHandler())
	var loseAck atomic.Bool
	loseAck.Store(true)
	intake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ingest/events" || !loseAck.Load() {
			mux.ServeHTTP(w, r)
			return
		}
		committed := httptest.NewRecorder()
		mux.ServeHTTP(committed, r)
		if committed.Code != http.StatusOK {
			t.Errorf("intake rejected the fixture: %s", committed.Body.String())
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer intake.Close()

	now := time.Now().UTC().Truncate(time.Second)
	var foreign, revised, throttle atomic.Bool
	var tokenRequests atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			t.Error("expected POST")
		}
		if r.URL.Path == "/oauth2/token" {
			if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != "fixture-id" || r.Form.Get("client_secret") != "fixture-secret" || r.Form.Get("grant_type") != "client_credentials" {
				t.Error("unexpected OAuth request")
			}
			tokenRequests.Add(1)
			fmt.Fprint(w, `{"access_token":"falcon-fixture-token","token_type":"bearer","expires_in":600}`)
			return
		}
		if r.URL.Path != "/alerts/combined/alerts/v1" || !strings.EqualFold(r.Header.Get("Authorization"), "Bearer falcon-fixture-token") {
			t.Error("unexpected Falcon request")
		}
		var q struct{ Filter, Sort, After string }
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Sort != "composite_id|asc" ||
			!strings.Contains(q.Filter, "cid:'"+cid+"'") || !strings.Contains(q.Filter, "updated_timestamp:<=") {
			t.Error("unexpected Falcon poll query")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		recordCID, id, status, next := cid, "alert:fixture:one", "new", "next-page"
		modified := now.Add(-10 * time.Minute)
		switch q.After {
		case "":
			if revised.Load() {
				modified, status = now.Add(-9*time.Minute), "in_progress"
			}
			if foreign.Load() {
				recordCID = foreignCID
			}
		case "next-page":
			id, next = "alert:fixture:two", ""
		default:
			t.Error("unexpected Falcon cursor")
		}
		fmt.Fprintf(w, `{"resources":[{"cid":%q,"composite_id":%q,"display_name":"Falcon fixture","severity_name":"High",
"status":%q,"created_timestamp":%q,"updated_timestamp":%q,"cmdline":"excluded"}],"meta":{"pagination":{"after":%q}},"errors":[]}`,
			recordCID, id, status, now.Add(-10*time.Minute).Format(time.RFC3339), modified.Format(time.RFC3339), next)
	}))
	defer provider.Close()

	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	newConnector := func() falcon.Connector {
		return falcon.Connector{API: falcon.APIClient(ctx, provider.Client(), origin, "fixture-id", "fixture-secret"),
			Intake: intake.Client(), Origin: origin, IntakeURL: dest, CID: cid, Token: token}
	}
	state := t.TempDir()
	if err := falcon.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "falcon-*"))
	if err != nil || len(files) != 2 {
		t.Fatalf("expected one checkpoint and lock, got %d entries: %v", len(files), err)
	}
	checkpoint := strings.TrimSuffix(files[0], ".lock")
	checkWindow := func(at time.Time) {
		t.Helper()
		data, err := os.ReadFile(checkpoint)
		if err != nil || strings.TrimSpace(string(data)) != at.Format(time.RFC3339Nano) {
			t.Fatalf("checkpoint %q, want %s: %v", data, at, err)
		}
	}
	checkWindow(now.Add(-65 * time.Minute))

	loseAck.Store(false)
	foreign.Store(true)
	restarted := newConnector()
	if err := falcon.Collect(ctx, restarted, state, now); err == nil || err.Error() != "falcon_scope" {
		t.Fatalf("foreign CID was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := falcon.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := falcon.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	if tokenRequests.Load() != 2 {
		t.Fatalf("expected OAuth once per connector, got %d", tokenRequests.Load())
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
		err := tx.QueryRow(ctx, `SELECT
   (SELECT count(*) FROM omnitrix.alerts WHERE title='CrowdStrike Falcon alert' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='falcon' AND normalized->'falcon_alert'->>'cid'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%cmdline%')`, cid).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 2 scoped alerts and 3 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"falcon-foreign","event":{"falcon_alert":{"cid":%q}}}`, foreignCID))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{FalconCID: cid})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign CID: %+v %v", batch.results, err)
	}
}
