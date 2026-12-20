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

	"github.com/HarisaranS/Omnitrix/internal/cortexxsoar"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCortexXSOAROutage(t *testing.T) {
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

	const host = "api-acme.xsoar.us.paloaltonetworks.com"
	const foreignHost = "api-other.xsoar.us.paloaltonetworks.com"
	const token = "test-cortex-xsoar-workspace-collector-token"
	tenant := fmt.Sprintf("cortex-xsoar-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"cortex-xsoar","sha256":%q,"cortex_xsoar_host":%q}]}`,
		tenant, tenant, fmt.Sprintf("%x", sha256.Sum256([]byte(token))), host)))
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
	var incomplete, revised, throttle, foreign atomic.Bool
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/xsoar/public/v1/incidents/search" || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "cortex-fixture-key" || r.Header.Get("x-xdr-auth-id") != "42" {
			t.Error("unexpected Cortex XSOAR request")
		}
		var request struct {
			Filter struct {
				FromDate, ToDate string
				Page, Size       int
				Sort             []struct {
					Field string
					Asc   bool
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q := request.Filter
		if q.FromDate == "" || q.ToDate != now.Add(-5*time.Minute).Format(time.RFC3339) ||
			q.Size != 100 || len(q.Sort) != 2 || q.Sort[0].Field != "created" || !q.Sort[0].Asc {
			t.Error("unexpected Cortex XSOAR query")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		const count = 101
		start := q.Page * q.Size
		end := min(start+q.Size, count)
		if incomplete.Load() {
			end = min(end, start+1)
		}
		items := []map[string]any{}
		for i := start; i < end; i++ {
			created := now.Add(-10 * time.Minute)
			modified, status := created, 1
			if i == 0 && revised.Load() {
				modified, status = now.Add(-9*time.Minute), 2
			}
			account := ""
			if foreign.Load() {
				account = "foreign-tenant"
			}
			items = append(items, map[string]any{"id": fmt.Sprint(i + 1), "created": created, "modified": modified,
				"status": status, "name": "Cortex fixture", "severity": 3, "details": "excluded", "account": account})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total": count, "data": items})
	}))
	defer provider.Close()

	origin, _ := cortexxsoar.Origin("https://" + host)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	api := provider.Client()
	transport := api.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.ServerName = "example.com"
	fixtureAddr := provider.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host+":443" {
			return nil, fmt.Errorf("unexpected Cortex dial host %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixtureAddr)
	}
	api.Transport = transport
	newConnector := func() cortexxsoar.Connector {
		return cortexxsoar.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			APIKeyID: "42", APIKey: "cortex-fixture-key", IntakeToken: token}
	}
	state := t.TempDir()
	if err := cortexxsoar.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "cortex-xsoar-*"))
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
	incomplete.Store(true)
	restarted := newConnector()
	if err := cortexxsoar.Collect(ctx, restarted, state, now); err == nil || err.Error() != "cortex_xsoar_response" {
		t.Fatalf("incomplete page was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	incomplete.Store(false)
	foreign.Store(true)
	if err := cortexxsoar.Collect(ctx, restarted, state, now); err == nil || err.Error() != "cortex_xsoar_scope" {
		t.Fatalf("foreign account was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := cortexxsoar.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := cortexxsoar.Collect(ctx, restarted, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='Cortex XSOAR incident' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='cortex-xsoar' AND normalized->'cortex_xsoar_incident'->>'api_host'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%details%')`, host).Scan(&alerts, &events)
		if err == nil && (alerts != 101 || events != 102) {
			return fmt.Errorf("expected 101 scoped alerts and 102 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"cortex-xsoar-foreign","event":{"cortex_xsoar_incident":{"api_host":%q}}}`, foreignHost))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{CortexXSOARHost: host})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign hostname: %+v %v", batch.results, err)
	}
}
