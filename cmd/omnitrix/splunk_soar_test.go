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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/splunksoar"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSplunkSOAROutage(t *testing.T) {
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

	const host = "splunksoar.example.com"
	const account = host + ":7"
	const foreignAccount = host + ":8"
	const token = "test-splunk-soar-workspace-collector-token"
	tenant := fmt.Sprintf("splunk-soar-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"splunk-soar","sha256":%q,"splunk_soar_account":%q}]}`,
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
		if r.URL.Path != "/rest/container" || r.Method != http.MethodGet ||
			r.Header.Get("ph-auth-token") != "splunk-soar-fixture-token" ||
			q.Get("sort") != "id" || q.Get("order") != "asc" || q.Get("page_size") != "100" ||
			q.Get("_filter_tenant_id") != "7" || q.Get("_filter_container_type") != `"case"` ||
			q.Get("_filter_create_time__lt") != fmt.Sprintf("%q", now.Add(-5*time.Minute).Format(time.RFC3339)) ||
			q.Get("_filter_create_time__gte") == "" {
			t.Error("unexpected Splunk SOAR request")
		}
		after, err := strconv.Atoi(q.Get("_filter_id__gt"))
		if err != nil || after < 0 || after > 101 {
			t.Error("invalid Splunk SOAR seek")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		created := now.Add(-10 * time.Minute)
		tenant := 7
		if foreign.Load() {
			tenant = 8
		}
		items := []map[string]any{}
		for id := after + 1; id <= min(after+100, 101); id++ {
			item := map[string]any{"id": id, "name": "SOAR fixture", "severity": "high", "status": "open", "tenant_id": tenant,
				"container_type": "case", "create_time": created.Format("2006-01-02T15:04:05"), "description": "excluded"}
			if id == 1 && revised.Load() {
				item["status"], item["close_time"] = "closed", now.Add(-9*time.Minute)
			}
			items = append(items, item)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 101 - after, "data": items})

	}))
	defer provider.Close()

	origin, _ := splunksoar.Origin("https://" + host)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	api := provider.Client()
	transport := api.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.ServerName = "example.com"
	fixtureAddr := provider.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host+":443" {
			return nil, fmt.Errorf("unexpected Splunk SOAR dial host %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixtureAddr)
	}
	api.Transport = transport
	newConnector := func() splunksoar.Connector {
		return splunksoar.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: account, APIToken: "splunk-soar-fixture-token", IntakeToken: token}
	}
	state := t.TempDir()
	if err := splunksoar.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "splunk-soar-*"))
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
	if err := splunksoar.Collect(ctx, restarted, state, now); err == nil || err.Error() != "splunk_soar_scope" {
		t.Fatalf("foreign tenant was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := splunksoar.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := splunksoar.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}

	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 102 {
		t.Fatalf("processed %d events: %v", n, err)
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var alerts, events int
		err := tx.QueryRow(ctx, `SELECT
   (SELECT count(*) FROM omnitrix.alerts WHERE title='Splunk SOAR incident container' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='splunk-soar' AND normalized->'splunk_soar_container'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, account).Scan(&alerts, &events)
		if err == nil && (alerts != 101 || events != 102) {
			return fmt.Errorf("expected 101 scoped alerts and 102 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"splunk-soar-foreign","event":{"splunk_soar_container":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{SplunkSOARAccount: account})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign tenant: %+v %v", batch.results, err)
	}
}
