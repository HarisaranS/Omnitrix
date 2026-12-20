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

func TestVisionOneOATOutage(t *testing.T) {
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
	const customer = "33333333-0000-4000-8000-000000000003"
	const accountID = "us:" + business
	const foreignAccount = "us:" + otherBusiness
	const token = "test-vision-one-oat-workspace-collector-token"
	tenant := fmt.Sprintf("vision-one-oat-test-%d", time.Now().UnixNano())
	config, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q],"collectors":[{"tenant":%q,"source":"vision-one-oat","sha256":%q,"vision_one_account":%q,"vision_one_oat_customer_id":%q}]}`,
		tenant, tenant, fmt.Sprintf("%x", sha256.Sum256([]byte(token))), accountID, customer)))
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
	var foreign, badLink, revised, throttle, badCustomer atomic.Bool
	var workbenchCalls atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer vision-one-oat-fixture-token" || r.Method != http.MethodGet {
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
		if r.URL.Path != "/v3.0/oat/detections" {
			t.Error("unexpected Vision One path")
		}
		if throttle.Swap(false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		id, customerID := "a1111111-0000-4000-8000-000000000001", customer
		if badCustomer.Load() {
			customerID = otherBusiness
		}
		modified := now.Add(-10 * time.Minute)
		next := "/v3.0/oat/detections?skipToken=next%2B%2F%3D"
		switch q.Get("skipToken") {
		case "":
			if q.Get("ingestedStartDateTime") == "" ||
				q.Get("ingestedEndDateTime") != now.Add(-5*time.Minute).Format(time.RFC3339) || q.Get("top") != "100" {
				t.Error("unexpected OAT time window")
			}
			if revised.Load() {
				modified = now.Add(-9 * time.Minute)
			}
			if badLink.Load() {
				next = "https://api.eu.xdr.trendmicro.com/v3.0/oat/detections?skipToken=invalid"
			}
		case "next+/=":
			id, next = "a1111111-0000-4000-8000-000000000002", ""
		default:
			t.Error("unexpected OAT cursor")
		}
		fmt.Fprintf(w, `{"items":[{"uuid":%q,"customerId":%q,"riskLevel":"high","filters":[{"name":"Observed fixture","mitreTacticIds":["TA0002"],"mitreTechniqueIds":["T1059.001"]}],
"detectedDateTime":%q,"ingestedDateTime":%q,"detail":{"objectCmd":"excluded"}}],"count":1,"totalCount":2,"nextLink":%q}`,
			id, customerID, now.Add(-48*time.Hour).Format(time.RFC3339), modified.Format(time.RFC3339), next)
	}))
	defer provider.Close()

	origin, _ := url.Parse(provider.URL)
	dest, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	newConnector := func() visionone.Connector {
		return visionone.Connector{API: provider.Client(), Intake: intake.Client(), Origin: origin, IntakeURL: dest,
			Account: accountID, APIKey: "vision-one-oat-fixture-token", IntakeToken: token}
	}
	state := t.TempDir()
	if err := visionone.CollectOAT(ctx, newConnector(), customer, state, now); err == nil || err.Error() != "intake_unavailable" {
		t.Fatalf("expected lost acknowledgement to leave the window pending, got %v", err)
	}
	files, err := filepath.Glob(filepath.Join(state, "vision-one-oat-*"))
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
	if err := visionone.CollectOAT(ctx, restarted, customer, state, now); err == nil || err.Error() != "vision_one_scope" {
		t.Fatalf("foreign business was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	if workbenchCalls.Load() != beforeMismatch {
		t.Fatal("queried Workbench with a key for the wrong business")
	}
	foreign.Store(false)
	badLink.Store(true)
	if err := visionone.CollectOAT(ctx, restarted, customer, state, now); err == nil || err.Error() != "vision_one_scope" {
		t.Fatalf("foreign pagination link was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	badLink.Store(false)
	badCustomer.Store(true)
	if err := visionone.CollectOAT(ctx, restarted, customer, state, now); err == nil || err.Error() != "vision_one_scope" {
		t.Fatalf("foreign OAT customer was not rejected: %v", err)
	}
	checkWindow(now.Add(-65 * time.Minute))
	badCustomer.Store(false)
	throttle.Store(true)
	if err := visionone.CollectOAT(ctx, restarted, customer, state, now); err != nil {
		t.Fatal(err)
	}
	checkWindow(now.Add(-5 * time.Minute))
	revised.Store(true)
	if err := visionone.CollectOAT(ctx, restarted, customer, state, now); err != nil {
		t.Fatal(err)
	}

	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 2 {
		t.Fatalf("processed %d events: %v", n, err)
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var alerts, events int
		err := tx.QueryRow(ctx, `SELECT
   (SELECT count(*) FROM omnitrix.alerts WHERE title='Trend Micro Vision One OAT detection' AND severity='high' AND provider_tenant=$2),
   (SELECT count(*) FROM omnitrix.events WHERE source='vision-one-oat' AND normalized->'vision_one_oat'->>'account'=$1
    AND normalized->>'class_uid'='2004' AND normalized->'vision_one_oat'->'mitre_techniques'->>0='T1059.001' AND convert_from(raw,'UTF8') NOT LIKE '%objectCmd%')`, accountID, accountID+":"+customer).Scan(&alerts, &events)
		if err == nil && (alerts != 2 || events != 2) {
			return fmt.Errorf("expected 2 scoped alerts and 2 events, got %d and %d", alerts, events)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"id":"vision-one-oat-foreign","event":{"vision_one_oat":{"account":%q}}}`, foreignAccount))
	batch, err := prepareIntake([]json.RawMessage{raw}, collector{VisionOneAccount: accountID, VisionOneOATCustomer: customer})
	if err != nil || batch.results[0].Status != "tenant_mismatch" {
		t.Fatalf("intake did not independently reject the foreign business: %+v %v", batch.results, err)
	}
}
