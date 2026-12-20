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

	"github.com/HarisaranS/Omnitrix/internal/qradar"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestQRadarOutage(t *testing.T) {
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

	const host = "qradar.example.com"
	const account = host + ":7"
	const foreignAccount = host + ":8"
	const token = "test-qradar-workspace-collector-token"
	tenant := fmt.Sprintf("qradar-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"qradar","sha256":%q,"qradar_account":%q}]}`,
		tenant, tenant, fmt.Sprintf("%x", sha256.Sum256([]byte(token))), account)))
	if err != nil {
		t.Fatal(err)
	}
	s := server{db: store{db}, config: config}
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
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		if r.URL.Path != "/api/siem/offenses" || r.Method != http.MethodGet ||
			r.Header.Get("SEC") != "qradar-fixture-token" || r.Header.Get("Version") != "25.0" ||
			r.Header.Get("Range") != "items=0-99" || q.Get("sort") != "+id" ||
			!strings.Contains(q.Get("fields"), "domain_id") {
			t.Error("unexpected QRadar request")
		}
		var start, end, after int64
		n, err := fmt.Sscanf(q.Get("filter"), "domain_id=7 and last_persisted_time>=%d and last_persisted_time<%d and id>%d", &start, &end, &after)
		if err != nil || n != 3 || end != now.Add(-5*time.Minute).UnixMilli() || start >= end {
			t.Errorf("unexpected QRadar query %q", q.Get("filter"))
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if after == 2 {
			w.Header().Set("Content-Range", "items */0")
			fmt.Fprint(w, `[]`)
			return
		}
		created := now.Add(-10 * time.Minute).UnixMilli()
		updated, domain, status := created, 7, "OPEN"
		if after == 0 && revised.Load() {
			updated, status = now.Add(-9*time.Minute).UnixMilli(), "CLOSED"
		}
		if foreign.Load() {
			domain = 8
		}
		w.Header().Set("Content-Range", "items 0-0/1")
		fmt.Fprintf(w, `[{"id":%d,"description":"QRadar fixture","severity":8,"status":%q,"domain_id":%d,
			"first_persisted_time":%d,"last_persisted_time":%d,"assigned_to":"excluded"}]`,
			after+1, status, domain, created, updated)
	}))
	defer provider.Close()

	origin, _ := qradar.Origin("https://" + host)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	api := provider.Client()
	transport := api.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.ServerName = "example.com"
	fixtureAddr := provider.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host+":443" {
			return nil, fmt.Errorf("unexpected QRadar dial host %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixtureAddr)
	}
	api.Transport = transport
	newConnector := func() qradar.Connector {
		return qradar.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: account, APIToken: "qradar-fixture-token", IntakeToken: token}
	}
	state := t.TempDir()
	if err := qradar.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "qradar-*"))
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
	if err := qradar.Collect(ctx, restarted, state, now); err == nil || err.Error() != "qradar_scope" {
		t.Fatalf("foreign domain was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := qradar.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := qradar.Collect(ctx, restarted, state, now); err != nil {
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
		err := tx.QueryRow(ctx, `SELECT
   (SELECT count(*) FROM omnitrix.alerts WHERE title='IBM QRadar offense' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='qradar' AND normalized->'qradar_offense'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%assigned_to%')`, account).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 2 scoped alerts and 3 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"qradar-foreign","event":{"qradar_offense":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{QRadarAccount: account})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign domain: %+v %v", batch.results, err)
	}
}
