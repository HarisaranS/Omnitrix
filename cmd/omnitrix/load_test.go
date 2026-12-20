package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPilotLoad(t *testing.T) {
	profile := os.Getenv("OMNITRIX_RUN_LOAD")
	growth := profile == "stage4"
	if profile != "1" && !growth {
		t.Skip("set OMNITRIX_RUN_LOAD=1 for the pilot workload or stage4 for ingestion and indexed search")
	}
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Fatal("set OMNITRIX_TEST_DATABASE to a migrated disposable database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 13*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store{pool}
	if err := db.validateRole(ctx); err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	for i := range rules {
		if rules[i].Title == "Failed sign-in" {
			rules[i].Level = "high"
		}
	}
	tenant := fmt.Sprintf("load-%d", time.Now().UnixNano())
	const token = "load-fixture-collector-not-a-credential"
	s := server{
		db: db, proxySecret: "load-fixture-proxy-not-a-credential",
		config: configuration{
			Tenants: []string{tenant},
			byDigest: map[[sha256.Size]byte]collector{
				sha256.Sum256([]byte(token)): {Tenant: tenant, Source: "pilot-load"},
			},
			bySubject: map[string]map[string]string{"load-analyst": {tenant: "analyst"}},
		},
	}
	api := httptest.NewServer(s.routes(http.NotFoundHandler()))
	defer api.Close()
	client := api.Client()
	client.Timeout = 10 * time.Second

	call := func(callCtx context.Context, method, path string, body []byte, out any) error {
		req, err := http.NewRequestWithContext(callCtx, method, api.URL+"/api/v1/"+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("X-Omnitrix-Subject", "load-analyst")
		req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		req.Header.Set("X-Omnitrix-Request", "analyst-console")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, data)
		}
		return json.NewDecoder(resp.Body).Decode(out)
	}
	sendBatch := func(label string, batch, size int) error {
		records := make([]map[string]any, size)
		padded := strings.Repeat("x", 850)
		for i := range records {
			labelText := "sign-in activity"
			if i == 0 {
				labelText = "sign-in specialized fixture"
			}
			status := 1
			if i%10 == 0 {
				status = 2
			}
			records[i] = map[string]any{
				"id": fmt.Sprintf("%s-%d-%d", label, batch, i),
				"event": map[string]any{
					"schema_version": "1.3.0", "time": time.Now().UnixMilli(),
					"class_uid": 3002, "activity_id": 1, "status_id": status, "message": labelText,
				},
				"raw": map[string]string{"message": padded},
			}
		}
		body, err := json.Marshal(map[string]any{"records": records})
		if err != nil {
			return err
		}
		var results []intakeResult
		if err := call(ctx, http.MethodPost, "ingest/events", body, &results); err != nil {
			return err
		}
		if len(results) != size {
			return fmt.Errorf("expected %d intake results, got %d", size, len(results))
		}
		for _, result := range results {
			if result.Status != "accepted" {
				return fmt.Errorf("unexpected intake outcome: %+v", result)
			}
		}
		return nil
	}
	if err := sendBatch("seed", 0, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.process(ctx, tenant, rules); err != nil {
		t.Fatal(err)
	}
	base := "tenants/" + tenant
	var queue page[alertRow]
	if err := call(ctx, http.MethodGet, base+"/alerts", nil, &queue); err != nil || len(queue.Items) != 1 {
		t.Fatalf("seed alert: %v (%d alerts)", err, len(queue.Items))
	}
	var opened caseRow
	if err := call(ctx, http.MethodPost, base+"/alerts/"+queue.Items[0].ID+"/case", []byte("{}"), &opened); err != nil {
		t.Fatal(err)
	}

	workCtx, stop := context.WithCancel(ctx)
	var worker sync.WaitGroup
	workerCount := 1
	if growth {
		workerCount = 2
	}
	for offset := range workerCount {
		worker.Go(func() { s.detectionWorker(workCtx, rules, offset) })
	}
	defer func() { stop(); worker.Wait() }()

	readerCtx, stopReaders := context.WithCancel(ctx)
	defer stopReaders()
	var readers sync.WaitGroup
	var samplesMu sync.Mutex
	samples := map[string][]time.Duration{"alerts": {}, "case detail": {}}
	var readFailure error
	for i := range 20 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			iteration := i
			for {
				select {
				case <-readerCtx.Done():
					return
				case <-ticker.C:
				}
				path, operation := "/alerts", "alerts"
				if iteration%2 == 0 {
					path, operation = "/cases/"+opened.ID, "case detail"
				}
				if growth && iteration%3 == 0 {
					path, operation = "/events?source=pilot-load&q=specialized", "event search"
				}
				iteration++
				start := time.Now()
				err := call(readerCtx, http.MethodGet, base+path, nil, new(json.RawMessage))
				elapsed := time.Since(start)
				if readerCtx.Err() != nil {
					return
				}
				samplesMu.Lock()
				if err != nil && readFailure == nil {
					readFailure = err
				}
				if err == nil {
					samples[operation] = append(samples[operation], elapsed)
				}
				samplesMu.Unlock()
			}
		}()
	}
	defer func() { stopReaders(); readers.Wait() }()

	type phase struct {
		label   string
		batches int
		every   time.Duration
	}
	phases := []phase{{"steady", 60, time.Second}, {"burst", 3000, 200 * time.Millisecond}}
	if growth {
		phases = []phase{{"steady", 300, 200 * time.Millisecond}, {"burst", 1800, time.Second / 15}}
	}
	for _, phase := range phases {
		start := time.Now()
		t.Logf("running %s workload for %s", phase.label, time.Duration(phase.batches)*phase.every)
		for i := range phase.batches {
			deadline := start.Add(time.Duration(i) * phase.every)
			if wait := time.Until(deadline); wait > 0 {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(wait):
				}
			}
			if err := sendBatch(phase.label, i, 100); err != nil {
				t.Fatal(err)
			}
		}
		if elapsed := time.Since(start); elapsed > time.Duration(phase.batches)*phase.every+time.Second {
			t.Errorf("%s throughput fell behind schedule: %s", phase.label, elapsed)
		}
		t.Logf("accepted %d events in %s", phase.batches*100, time.Since(start))
	}

	for _, phase := range phases {
		deadline := time.Now().Add(60 * time.Second)
		var events, alerts int
		var p95 float64
		for {
			err := db.transaction(ctx, tenant, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(e.id), count(a.id),
					coalesce(percentile_cont(0.95) WITHIN GROUP
						(ORDER BY extract(epoch FROM a.created_at - e.received_at)), 0)::double precision
					FROM omnitrix.events e
					LEFT JOIN omnitrix.alerts a ON (e.tenant, e.id) = (a.tenant, a.event_id)
					WHERE e.tenant = $1 AND e.source_event_id LIKE $2`, tenant, phase.label+"-%").Scan(&events, &alerts, &p95)
			})
			if err != nil {
				t.Fatal(err)
			}
			if alerts == phase.batches*10 || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Logf("%s: %d stored events, %d detections, p95 detection %.3fs", phase.label, events, alerts, p95)
		if events != phase.batches*100 || alerts != phase.batches*10 || p95 >= 60 {
			t.Errorf("%s detection acceptance gate failed", phase.label)
		}
	}
	stopReaders()
	readers.Wait()
	if readFailure != nil {
		t.Error(readFailure)
	}
	for operation, values := range samples {
		if len(values) == 0 {
			t.Errorf("no samples for %s", operation)
			continue
		}
		slices.Sort(values)
		p95 := values[(95*len(values)+99)/100-1]
		t.Logf("%s: %d reads, p95 %s", operation, len(values), p95)
		if p95 >= 500*time.Millisecond {
			t.Errorf("%s latency acceptance gate failed", operation)
		}
	}
}
