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

	"github.com/HarisaranS/Omnitrix/internal/sentinelone"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSentinelOneCloudOutage(t *testing.T) {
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

	const accountID = "1111111111111111111"
	const site = "2222222222222222222"
	const foreignSite = "2222222222222222223"
	const token = "test-sentinelone-cloud-workspace-collector-token"
	tenant := fmt.Sprintf("sentinelone-cloud-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"sentinelone-cloud","sha256":%q,"sentinelone_account_id":%q,"sentinelone_cloud_site_id":%q}]}`,
		tenant, tenant, fmt.Sprintf("%x", sha256.Sum256([]byte(token))), accountID, site)))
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
		if r.URL.Path != "/web/api/v2.1/cloud-detection/alerts" || r.Method != http.MethodGet ||
			r.Header.Get("Authorization") != "ApiToken sentinelone-cloud-fixture-token" ||
			q.Get("siteIds") != site || q.Get("accountIds") != accountID || q.Get("createdAt__gte") == "" ||
			q.Get("createdAt__lt") != now.Add(-5*time.Minute).Format(time.RFC3339) {
			t.Error("unexpected SentinelOne request")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		recordSite, id, status := site, "3333333333333333333", "unresolved"
		modified := now.Add(-10 * time.Minute)
		next := json.RawMessage(`"next+/=page"`)
		switch q.Get("cursor") {
		case "":
			if revised.Load() {
				modified, status = now.Add(-9*time.Minute), "in_progress"
			}
			if foreign.Load() {
				recordSite = foreignSite
			}
		case "next+/=page":
			id, next = "4444444444444444444", json.RawMessage("null")
		default:
			t.Error("unexpected SentinelOne cursor")
		}
		fmt.Fprintf(w, `{"data":[{"agentDetectionInfo":{"siteId":%q},
"alertInfo":{"alertId":%q,"incidentStatus":%q,"createdAt":%q,"updatedAt":%q},
"ruleInfo":{"name":"Cloud fixture","severity":"High"},"sourceProcessInfo":{"commandline":"excluded"}}],"pagination":{"nextCursor":%s}}`,
			recordSite, id, status, now.Add(-10*time.Minute).Format(time.RFC3339), modified.Format(time.RFC3339), next)
	}))
	defer provider.Close()

	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	newConnector := func() sentinelone.Connector {
		return sentinelone.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			AccountID: accountID, APIToken: "sentinelone-cloud-fixture-token", IntakeToken: token}
	}
	state := t.TempDir()
	if err := sentinelone.CollectCloud(ctx, newConnector(), site, state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "sentinelone-cloud-*"))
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
	if err := sentinelone.CollectCloud(ctx, restarted, site, state, now); err == nil || err.Error() != "sentinelone_scope" {
		t.Fatalf("foreign site was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	foreign.Store(false)
	throttle.Store(true)
	if err := sentinelone.CollectCloud(ctx, restarted, site, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := sentinelone.CollectCloud(ctx, restarted, site, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='SentinelOne Cloud Detection alert' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='sentinelone-cloud' AND normalized->'sentinelone_cloud_alert'->>'account_id'=$3
    AND normalized->'sentinelone_cloud_alert'->>'site_id'=$2 AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%commandline%')`, accountID+":"+site, site, accountID).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 2 scoped alerts and 3 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"sentinelone-cloud-foreign","event":{"sentinelone_cloud_alert":{"account_id":%q,"site_id":%q}}}`, accountID, foreignSite))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{SentinelOneAccount: accountID, SentinelOneCloudSite: site})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign site: %+v %v", batch.results, err)
	}
}
