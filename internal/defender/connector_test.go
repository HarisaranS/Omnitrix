package defender

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

func TestCollectWindow(t *testing.T) {
	const tenant = "7ae06694-2d9f-4e85-9a77-56306ac1111d"
	now := time.Now().UTC().Truncate(time.Second)
	var mu sync.Mutex
	var graphCalls int
	var wrongTenant, denied bool
	var intakeIDs []string
	var states []collector.Report
	var graphOrigin string
	graph := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Query().Get("$skiptoken") != "" {
			fmt.Fprint(w, `{"value":[]}`)
			return
		}
		if r.URL.Path != "/v1.0/security/alerts_v2" || r.URL.Query().Get("$filter") == "" {
			t.Error("missing Graph endpoint or filter")
		}
		graphCalls++
		if denied {
			http.Error(w, "provider error detail", http.StatusForbidden)
			return
		}
		if graphCalls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		responseTenant := tenant
		if wrongTenant {
			responseTenant = "287cb288-c8d8-47e4-b4d9-15cd16471111"
		}
		fmt.Fprintf(w, `{"value":[{"id":"mde-1","tenantId":%q,"serviceSource":"microsoftDefenderForEndpoint","title":"Defender fixture","severity":"high","status":"new","createdDateTime":%q,"lastUpdateDateTime":%q,"evidence":[{"@odata.type":"#microsoft.graph.security.deviceEvidence","mdeDeviceId":"endpoint-01","deviceDnsName":"workstation.example","osPlatform":"Windows"},{"@odata.type":"#microsoft.graph.security.processEvidence","commandLine":"must-not-be-forwarded"}]}],"@odata.nextLink":%q}`,
			responseTenant, now.Add(-5*time.Minute).Format(time.RFC3339), now.Add(-4*time.Minute).Format(time.RFC3339),
			graphOrigin+"/v1.0/security/alerts_v2?$skiptoken=2")
	}))
	defer graph.Close()
	graphOrigin = graph.URL

	intake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("missing intake credential")
		}
		if r.URL.Path == "/api/v1/ingest/status" {
			var report collector.Report
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				t.Error(err)
			}
			states = append(states, report)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var batch struct{ Records []collector.Record[Evidence] }
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Records) != 1 {
			t.Errorf("invalid batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		record := batch.Records[0]
		if len(record.Raw.Devices) != 1 || record.Raw.Devices[0].Name != "workstation.example" || record.Raw.TenantID != tenant {
			t.Errorf("unexpected endpoint evidence: %+v", record.Raw)
		}
		if _, exists := record.Normalized["commandLine"]; exists {
			t.Error("forwarded unsupported process evidence")
		}
		status := "accepted"
		if len(intakeIDs) > 0 {
			status = "duplicate"
		}
		intakeIDs = append(intakeIDs, record.ID)
		fmt.Fprintf(w, `[{"id":%q,"status":%q}]`, record.ID, status)
	}))
	defer intake.Close()

	endpoint, _ := url.Parse(graph.URL + "/v1.0/security/alerts_v2")
	target, _ := url.Parse(intake.URL + "/api/v1/ingest/events")
	c := Connector{Graph: graph.Client(), Intake: intake.Client(), Endpoint: endpoint, IntakeURL: target, Tenant: tenant, IntakeToken: "fixture"}
	state := filepath.Join(t.TempDir(), "checkpoint")
	for _, at := range []time.Time{now, now.Add(time.Minute)} {
		if err := CollectWindow(context.Background(), c, state, at); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	wrongTenant = true
	mu.Unlock()
	if err = CollectWindow(context.Background(), c, state, now.Add(2*time.Minute)); err == nil || err.Error() != "defender_tenant" {
		t.Fatalf("expected tenant mismatch, got %v", err)
	}
	mu.Lock()
	denied = true
	mu.Unlock()
	if err = CollectWindow(context.Background(), c, state, now.Add(3*time.Minute)); err == nil || err.Error() != "defender_access" {
		t.Fatalf("expected Defender permission denial, got %v", err)
	}
	after, err := os.ReadFile(state)
	if err != nil || string(after) != string(checkpoint) {
		t.Fatalf("checkpoint advanced on rejected tenant: %q, %v", after, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(intakeIDs) != 2 || intakeIDs[0] != intakeIDs[1] {
		t.Fatalf("expected stable retry IDs and no mismatched intake: %v", intakeIDs)
	}
	want := []collector.Report{
		{State: "retrying", ErrorCode: "defender_throttled", Attempt: 1},
		{State: "healthy", Attempt: 2},
		{State: "healthy", Attempt: 1},
		{State: "error", ErrorCode: "defender_tenant", Attempt: 1},
		{State: "error", ErrorCode: "defender_access", Attempt: 1},
	}
	if !reflect.DeepEqual(states, want) {
		t.Fatalf("health reports: got %+v, want %+v", states, want)
	}
}
