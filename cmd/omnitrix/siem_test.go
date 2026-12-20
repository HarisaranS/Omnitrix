package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/siem"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSIEMPullOutage(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	cfg := configuration{byDigest: map[[sha256.Size]byte]collector{}}
	suffix := time.Now().UnixNano()
	for _, mode := range []string{"splunk", "wazuh"} {
		token := "local-siem-test-credential-for-" + mode
		tenant := fmt.Sprintf("%s-%d", mode, suffix)
		cfg.Tenants = append(cfg.Tenants, tenant)
		cfg.byDigest[sha256.Sum256([]byte(token))] = collector{Tenant: tenant, Source: mode}
	}
	s := server{db: store{pool}, config: cfg}
	route := s.routes(http.NotFoundHandler())
	var drop atomic.Bool
	intake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !drop.Load() || r.URL.Path != "/api/v1/ingest/events" {
			route.ServeHTTP(w, r)
			return
		}
		result := httptest.NewRecorder()
		route.ServeHTTP(result, r)
		if result.Code != 200 {
			t.Errorf("fixture intake failed: %s", result.Body.String())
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
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected provider method")
		}
		// PollWindow begins catch-up at one hour before the collection cutoff.
		stamp := now.Add(-time.Hour).Format(time.RFC3339)
		switch r.URL.Path {
		case "/services/search/v2/jobs/export":
			if r.Header.Get("Authorization") != "Bearer fixture-secret" || r.FormValue("search") != `| savedsearch "Omnitrix Audit"` ||
				r.FormValue("earliest_time") == "" || r.FormValue("latest_time") == "" {
				t.Error("invalid Splunk request")
			}
			fmt.Fprintf(w, `{"preview":false,"result":{"event_id":"one","event_time":%q,"actor":"splunk-user","action":"authentication-failure"}}`, stamp)
		case "/wazuh-findings-v5-*/_search":
			user, password, ok := r.BasicAuth()
			if !ok || user != "fixture-user" || password != "fixture-secret" {
				t.Error("invalid Wazuh request")
			}
			fmt.Fprintf(w, `{"timed_out":false,"_shards":{"failed":0},"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_id":"one","_index":"wazuh-findings-v5-system-activity","_source":{"@timestamp":%q,"event":{"action":"authentication-failure"},"user":{"name":"wazuh-user"}}}]}}`, stamp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	origin, _ := url.Parse(provider.URL)
	target, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = provider.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, mode := range []string{"splunk", "wazuh"} {
		dir := t.TempDir()
		p := siem.Pull{Mode: mode, Search: "Omnitrix Audit", User: "fixture-user", Secret: "fixture-secret",
			Token: "local-siem-test-credential-for-" + mode, Origin: origin, IntakeURL: target, Client: client}
		drop.Store(true)
		if err := siem.Collect(ctx, p, dir, now); err == nil {
			t.Fatal("expected a lost acknowledgement failure")
		}
		drop.Store(false)
		for range 2 {
			if err := siem.Collect(ctx, p, dir, now); err != nil {
				t.Fatal(err)
			}
		}
		tenant := fmt.Sprintf("%s-%d", mode, suffix)
		if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 1 {
			t.Fatalf("%s processed %d: %v", mode, n, err)
		}
		err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			var count int
			err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.alerts a JOIN omnitrix.events e
    ON (a.tenant,a.event_id)=(e.tenant,e.id) WHERE a.title='Failed sign-in' AND e.normalized->>'actor'=$1`, mode+"-user").Scan(&count)
			if err == nil && count != 1 {
				return fmt.Errorf("%s: expected one alert, got %d", mode, count)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
