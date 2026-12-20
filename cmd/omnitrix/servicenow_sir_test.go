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

	"github.com/HarisaranS/Omnitrix/internal/servicenowsir"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestServiceNowSIROutage(t *testing.T) {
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

	const host = "servicenowsir.example.com"
	const account = host + ":global"
	const foreignAccount = host + ":aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const token = "test-servicenow-sir-workspace-collector-token"
	tenant := fmt.Sprintf("servicenow-sir-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"servicenow-sir","sha256":%q,"servicenow_sir_account":%q}]}`,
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
		if r.URL.Path == "/oauth_token.do" {
			if r.Method != http.MethodPost || r.ParseForm() != nil ||
				r.Form.Get("grant_type") != "client_credentials" ||
				r.Form.Get("client_id") != "fixture-client" || r.Form.Get("client_secret") != "fixture-secret" {
				t.Error("unexpected OAuth request")
			}
			fmt.Fprint(w, `{"access_token":"fixture-service-now","token_type":"Bearer","expires_in":3600}`)
			return
		}
		q := r.URL.Query()
		const dateLayout = "2006-01-02 15:04:05"
		expression := q.Get("sysparm_query")
		if r.URL.Path != "/api/now/v2/table/sn_si_incident" || r.Method != http.MethodGet ||
			r.Header.Get("Authorization") != "Bearer fixture-service-now" ||
			!strings.HasPrefix(expression, "sys_domain=global^sys_updated_on>=") ||
			!strings.HasSuffix(expression, "^sys_updated_on<"+now.Add(-5*time.Minute).Format(dateLayout)+"^ORDERBYsys_id") ||
			q.Get("sysparm_limit") != "100" || q.Get("sysparm_display_value") != "false" {
			t.Error("unexpected ServiceNow query")
		}
		offset, err := strconv.Atoi(q.Get("sysparm_offset"))
		if err != nil || (offset != 0 && offset != 100) {
			t.Error("invalid ServiceNow offset")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		domain := "global"
		if foreign.Load() {
			domain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}
		items := []map[string]any{}
		for id := offset + 1; id <= min(offset+100, 101); id++ {
			updated, state := now.Add(-10*time.Minute), "2"
			if id == 1 && revised.Load() {
				updated, state = now.Add(-9*time.Minute), "3"
			}
			items = append(items, map[string]any{"sys_id": fmt.Sprintf("%032x", id), "short_description": "SIR fixture",
				"priority": "2", "state": state, "sys_domain": domain, "sys_created_on": now.Add(-72 * time.Hour).Format(dateLayout),
				"sys_updated_on": updated.Format(dateLayout), "description": "excluded"})
		}
		w.Header().Set("X-Total-Count", "101")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": items})

	}))
	defer provider.Close()

	origin, _ := servicenowsir.Origin("https://" + host)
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
	newConnector := func() servicenowsir.Connector {
		return servicenowsir.Connector{API: servicenowsir.APIClient(ctx, api, origin, "fixture-client", "fixture-secret"), Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: account, IntakeToken: token}
	}
	state := t.TempDir()
	if err := servicenowsir.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "servicenow-sir-*"))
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
	if err := servicenowsir.Collect(ctx, restarted, state, now); err == nil || err.Error() != "servicenow_sir_scope" {
		t.Fatalf("foreign domain was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := servicenowsir.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := servicenowsir.Collect(ctx, restarted, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='ServiceNow security incident' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='servicenow-sir' AND normalized->'servicenow_sir_incident'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, account).Scan(&alerts, &events)
		if err == nil && (alerts != 101 || events != 102) {
			return fmt.Errorf("expected 101 scoped alerts and 102 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"servicenow-sir-foreign","event":{"servicenow_sir_incident":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{ServiceNowSIRAccount: account})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign domain: %+v %v", batch.results, err)
	}
}
