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

	"github.com/HarisaranS/Omnitrix/internal/qradarsoar"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestQRadarSOAROutage(t *testing.T) {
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

	const host = "qradarsoar.example.com"
	const account = host + ":7"
	const foreignAccount = host + ":8"
	const token = "test-qradar-soar-workspace-collector-token"
	tenant := fmt.Sprintf("qradar-soar-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"qradar-soar","sha256":%q,"qradar_soar_account":%q}]}`,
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
		key, secret, ok := r.BasicAuth()
		if r.URL.Path != "/rest/orgs/7/incidents/query_paged" || r.Method != http.MethodPost ||
			!ok || key != "fixture-key" || secret != "fixture-secret" ||
			r.URL.Query().Get("handle_format") != "names" {
			t.Error("unexpected QRadar SOAR request")
		}
		var q struct {
			Filters []struct {
				Conditions []struct {
					Field  string `json:"field_name"`
					Method string
					Value  int64
				}
			}
			Sorts []struct {
				Field string `json:"field_name"`
				Type  string
			}
			Start, Length int
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q.Filters) != 1 || len(q.Filters[0].Conditions) != 3 {
			t.Error("invalid SOAR query structure")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conditions := q.Filters[0].Conditions
		after := conditions[2].Value
		if conditions[0].Field != "inc_last_modified_date" || conditions[0].Method != "gte" ||
			conditions[1].Field != "inc_last_modified_date" || conditions[1].Method != "lte" ||
			conditions[1].Value != now.Add(-5*time.Minute).UnixMilli()-1 ||
			conditions[2].Field != "id" || conditions[2].Method != "gt" || q.Start != 0 || q.Length != 100 ||
			len(q.Sorts) != 1 || q.Sorts[0].Field != "id" || q.Sorts[0].Type != "asc" {
			t.Error("unexpected SOAR search window or paging")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if after == 2 {
			fmt.Fprint(w, `{"recordsFiltered":0,"data":[]}`)
			return
		}
		created := now.Add(-48 * time.Hour).UnixMilli()
		updated, org, status := now.Add(-10*time.Minute).UnixMilli(), 7, "A"
		if after == 0 && revised.Load() {
			updated, status = now.Add(-9*time.Minute).UnixMilli(), "C"
		}
		if foreign.Load() {
			org = 8
		}
		fmt.Fprintf(w, `{"recordsFiltered":1,"data":[{"id":%d,"name":"SOAR fixture","severity_code":{"name":"High"},"plan_status":%q,
			"org_id":%d,"create_date":%d,"inc_last_modified_date":%d,"description":"excluded"}]}`,
			after+1, status, org, created, updated)

	}))
	defer provider.Close()

	origin, _ := qradarsoar.Origin("https://" + host)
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
	newConnector := func() qradarsoar.Connector {
		return qradarsoar.Connector{API: api, Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: account, KeyID: "fixture-key", Secret: "fixture-secret", IntakeToken: token}
	}
	state := t.TempDir()
	if err := qradarsoar.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "qradar-soar-*"))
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
	if err := qradarsoar.Collect(ctx, restarted, state, now); err == nil || err.Error() != "qradar_soar_scope" {
		t.Fatalf("foreign organization was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := qradarsoar.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := qradarsoar.Collect(ctx, restarted, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='IBM QRadar SOAR incident' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='qradar-soar' AND normalized->'qradar_soar_incident'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, account).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 2 scoped alerts and 3 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"qradar-soar-foreign","event":{"qradar_soar_incident":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{QRadarSOARAccount: account})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign organization: %+v %v", batch.results, err)
	}
}
