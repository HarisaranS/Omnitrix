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

	"github.com/HarisaranS/Omnitrix/internal/visionone"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestVisionOneOutage(t *testing.T) {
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

	const business = "11111111-0000-4000-8000-000000000001"
	const otherBusiness = "22222222-0000-4000-8000-000000000002"
	const accountID = "us:" + business
	const foreignAccount = "us:" + otherBusiness
	const token = "test-vision-one-workspace-collector-token"
	tenant := fmt.Sprintf("vision-one-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"vision-one","sha256":%q,"vision_one_account":%q}]}`,
		tenant, tenant, fmt.Sprintf("%x", sha256.Sum256([]byte(token))), accountID)))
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
	var foreign, badLink, revised, throttle atomic.Bool
	var workbenchCalls atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer vision-one-fixture-token" || r.Method != http.MethodGet {
			t.Error("unexpected Vision One authorization or method")
		}
		if r.URL.Path == "/v3.0/business/profile" {
			id := business
			if foreign.Load() {
				id = otherBusiness
			}
			fmt.Fprintf(w, `{"businessId":%q,"businessName":"Fixture company"}`, id)
			return
		}
		workbenchCalls.Add(1)
		q := r.URL.Query()
		if r.URL.Path != "/v3.0/workbench/alerts" {
			t.Error("unexpected Vision One path")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		id, status := "WB-9002-20250101-00001", "Open"
		modified := now.Add(-10 * time.Minute)
		next := "/v3.0/workbench/alerts?skipToken=next%2B%2F%3D"
		switch q.Get("skipToken") {
		case "":
			if q.Get("dateTimeTarget") != "updatedDateTime" || q.Get("startDateTime") == "" ||
				q.Get("endDateTime") != now.Add(-5*time.Minute).Format(time.RFC3339) || q.Get("orderBy") != "id asc" {
				t.Error("unexpected Workbench time window")
			}
			if revised.Load() {
				modified, status = now.Add(-9*time.Minute), "In Progress"
			}
			if badLink.Load() {
				next = "https://api.eu.xdr.trendmicro.com/v3.0/workbench/alerts?skipToken=invalid"
			}
		case "next+/=":
			id, next = "WB-9002-20250101-00002", ""
		default:
			t.Error("unexpected Workbench cursor")
		}
		fmt.Fprintf(w, `{"items":[{"id":%q,"model":"Vision One fixture","severity":"high","status":%q,
"createdDateTime":%q,"updatedDateTime":%q,"description":"excluded"}],"count":1,"totalCount":2,"nextLink":%q}`,
			id, status, now.Add(-10*time.Minute).Format(time.RFC3339), modified.Format(time.RFC3339), next)
	}))
	defer provider.Close()

	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	newConnector := func() visionone.Connector {
		return visionone.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: accountID, APIKey: "vision-one-fixture-token", IntakeToken: token}
	}
	state := t.TempDir()
	if err := visionone.Collect(ctx, newConnector(), state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "vision-one-*"))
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
	beforeMismatch := workbenchCalls.Load()
	restarted := newConnector()
	if err := visionone.Collect(ctx, restarted, state, now); err == nil || err.Error() != "vision_one_scope" {
		t.Fatalf("foreign business was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	if workbenchCalls.Load() != beforeMismatch {
		t.Fatal("queried Workbench with a key for the wrong business")
	}
	foreign.Store(false)
	badLink.Store(true)
	if err := visionone.Collect(ctx, restarted, state, now); err == nil || err.Error() != "vision_one_scope" {
		t.Fatalf("foreign pagination link was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	badLink.Store(false)
	throttle.Store(true)
	if err := visionone.Collect(ctx, restarted, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := visionone.Collect(ctx, restarted, state, now); err != nil {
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
   (SELECT count(*) FROM omnitrix.alerts WHERE title='Trend Micro Vision One alert' AND severity='high' AND provider_tenant=$1),
   (SELECT count(*) FROM omnitrix.events WHERE source='vision-one' AND normalized->'vision_one_alert'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND convert_from(raw,'UTF8') NOT LIKE '%description%')`, accountID).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 3) {
			return fmt.Errorf("expected 2 scoped alerts and 3 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"vision-one-foreign","event":{"vision_one_alert":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{VisionOneAccount: accountID})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign business: %+v %v", batch.results, err)
	}
}
