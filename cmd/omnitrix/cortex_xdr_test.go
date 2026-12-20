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

	"github.com/HarisaranS/Omnitrix/internal/cortexxdr"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCortexXDROutage(t *testing.T) {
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

	const host = "api-acme.xdr.us.paloaltonetworks.com"
	const foreignHost = "api-other.xdr.us.paloaltonetworks.com"
	const token = "test-cortex-xdr-workspace-collector-token"
	tenant := fmt.Sprintf("cortex-xdr-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"cortex-xdr","sha256":%q,"cortex_xdr_host":%q}]}`,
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
	var incomplete, revised, throttle atomic.Bool
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/public_api/v1/issue/search" || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "cortex-fixture-key" || r.Header.Get("x-xdr-auth-id") != "42" {
			t.Error("unexpected Cortex XDR request")
		}
		var request struct {
			Query struct {
				Filters []struct {
					Field, Operator string
					Value           int64
				}
				From int `json:"search_from"`
				To   int `json:"search_to"`
				Sort struct{ Field, Keyword string }
			} `json:"request_data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q := request.Query
		if len(q.Filters) != 2 || q.Filters[0].Field != "_insert_time" || q.Filters[0].Operator != "gte" ||
			q.Filters[1].Field != "_insert_time" || q.Filters[1].Operator != "lte" ||
			q.Filters[1].Value != now.Add(-5*time.Minute).UnixMilli() || q.Sort.Field != "id" ||
			q.Sort.Keyword != "asc" || q.To-q.From != 100 {
			t.Error("unexpected Cortex XDR query")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		const count = 101
		end := min(q.To, count)
		if incomplete.Load() {
			end = min(end, q.From+1)
		}
		items := []map[string]any{}
		for i := q.From; i < end; i++ {
			inserted := now.Add(-10 * time.Minute).UnixMilli()
			updated, status := inserted, "New"
			if i == 0 && revised.Load() {
				updated, status = now.Add(-9*time.Minute).UnixMilli(), "In Progress"
			}
			items = append(items, map[string]any{"id": i + 1, "_insert_time": inserted, "last_update_timestamp": updated,
				"status.progress": status, "name": "Cortex fixture", "severity": "HIGH", "description": "excluded"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"reply": map[string]any{"FILTER_COUNT": count, "TOTAL_COUNT": 250, "DATA": items}})
	}))
	defer provider.Close()

	origin, _ := cortexxdr.Origin("https://" + host)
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
	newConnector := func() cortexxdr.Connector {
		return cortexxdr.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			APIKeyID: "42", APIKey: "cortex-fixture-key", IntakeToken: token}
	}
	state := t.TempDir()
	if err := cortexxdr.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "cortex-xdr-*"))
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
	if err := cortexxdr.Collect(ctx, restarted, state, now); err == nil || err.Error() != "cortex_xdr_response" {
		t.Fatalf("incomplete page was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	incomplete.Store(false)
	throttle.Store(true)
	if err := cortexxdr.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := cortexxdr.Collect(ctx, restarted, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='Cortex XDR issue' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='cortex-xdr' AND normalized->'cortex_xdr_issue'->>'api_host'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, host).Scan(&alerts, &events)
		if err == nil && (alerts != 101 || events != 102) {
			return fmt.Errorf("expected 101 scoped alerts and 102 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"cortex-xdr-foreign","event":{"cortex_xdr_issue":{"api_host":%q}}}`, foreignHost))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{CortexXDRHost: host})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign hostname: %+v %v", batch.results, err)
	}
}
