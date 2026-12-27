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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPilotLoad(t *testing.T) {
	profile := os.Getenv("OMNITRIX_RUN_LOAD")
	soak := profile == "multi24" || profile == "soak24" || profile == "soak-smoke"
	multi := profile == "multi24" || profile == "multi" || profile == "multi-smoke"
	mixed := multi || soak || profile == "mixed" || profile == "mixed-smoke"
	growth := profile == "stage4" || mixed
	if profile != "1" && !growth {
		t.Skip("set OMNITRIX_RUN_LOAD=1 for the pilot workload, stage4 for indexed search, or mixed for workflow recovery")
	}
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Fatal("set OMNITRIX_TEST_DATABASE to a migrated disposable database")
	}
	budget := 13 * time.Minute
	if soak {
		budget = 25 * time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.MaxConns = 16
	poolConfig.ConnConfig.RuntimeParams["statement_timeout"] = "5000"
	poolConfig.ConnConfig.RuntimeParams["lock_timeout"] = "3000"
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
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
	type analystKey struct{}
	type senderKey struct{}
	sources := []string{"pilot-load"}
	if multi {
		sources = []string{"entra", "okta", "google-workspace", "windows-security", "linux-journald"}
		for _, src := range sources {
			s.config.byDigest[sha256.Sum256([]byte(token+src))] = collector{Tenant: tenant, Source: src}
		}
	}
	for i := range 20 {
		s.config.bySubject[fmt.Sprintf("load-reader-%02d", i)] = map[string]string{tenant: "analyst"}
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
		subject, ok := callCtx.Value(analystKey{}).(string)
		if !ok {
			subject = "load-analyst"
		}
		req.Header.Set("X-Omnitrix-Subject", subject)
		req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		req.Header.Set("X-Omnitrix-Request", "analyst-console")
		req.Header.Set("Content-Type", "application/json")
		src, _ := callCtx.Value(senderKey{}).(string)
		req.Header.Set("Authorization", "Bearer "+token+src)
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
	var replays atomic.Int64
	sendBatch := func(label string, batch, size int) error {
		ctx := ctx
		if multi {
			ctx = context.WithValue(ctx, senderKey{}, sources[batch%len(sources)])
		}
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
			actor := ""
			if mixed {
				population := 2000
				if soak {
					population = 10000
				}
				actor = fmt.Sprintf("operator%04d", (batch*100+i)%population)
			}
			records[i] = map[string]any{
				"id": fmt.Sprintf("%s-%d-%d", label, batch, i),
				"event": map[string]any{
					"schema_version": "1.3.0", "time": time.Now().UnixMilli(),
					"class_uid": 3002, "activity_id": 1, "status_id": status, "message": labelText, "actor": actor,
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
		for i, result := range results {
			if result.Index != i || result.Status != "accepted" || result.ID != records[i]["id"] {
				return fmt.Errorf("unexpected intake outcome: %+v", result)
			}
		}
		if mixed && (batch/len(sources))%20 == 0 && size == 100 {
			var retry []intakeResult
			if err := call(ctx, http.MethodPost, "ingest/events", body, &retry); err != nil {
				return err
			}
			if len(retry) != size {
				return fmt.Errorf("incomplete replay")
			}
			for i, result := range retry {
				if result.Status != "duplicate" || result.Index != i || result.ID != records[i]["id"] {
					return fmt.Errorf("replay outcome: %+v", result)
				}
			}
			replays.Add(int64(len(retry)))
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

	var stop context.CancelFunc
	var worker sync.WaitGroup
	workerCount := 1
	if growth {
		workerCount = 2
	}
	startWorkers := func() {
		workCtx, cancelWorkers := context.WithCancel(ctx)
		stop = cancelWorkers
		for offset := range workerCount {
			worker.Go(func() { s.detectionWorker(workCtx, rules, offset) })
		}
		if mixed {
			worker.Go(func() { s.behaviorWorker(workCtx) })
		}
	}
	startWorkers()
	defer func() { stop(); worker.Wait() }()

	readerCtx, stopReaders := context.WithCancel(ctx)
	defer stopReaders()
	var readers sync.WaitGroup
	var samplesMu sync.Mutex
	samples := map[string][]time.Duration{"alerts": {}, "case detail": {}}
	if growth {
		samples["event search"] = nil
	}
	var readFailure error
	if mixed {
		samples["case workflow"] = nil
		readers.Go(func() {
			interval := 2 * time.Second
			if soak {
				interval = 10 * time.Second
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-readerCtx.Done():
					return
				case <-ticker.C:
				}
				start := time.Now()
				err := loadCaseWorkflow(ctx, base, call)
				samplesMu.Lock()
				if err != nil && readFailure == nil {
					readFailure = err
				}
				if err == nil {
					samples["case workflow"] = append(samples["case workflow"], time.Since(start))
				}
				samplesMu.Unlock()
			}
		})
	}
	for i := range 20 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			reader := context.WithValue(ctx, analystKey{}, fmt.Sprintf("load-reader-%02d", i))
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
					path, operation = "/events?source="+sources[i%len(sources)]+"&q=specialized", "event search"
				}
				iteration++
				start := time.Now()
				var rows page[eventRow]
				var out any = new(json.RawMessage)
				if operation == "event search" {
					out = &rows
				}
				err := call(reader, http.MethodGet, base+path, nil, out)
				if err == nil && operation == "event search" && len(rows.Items) == 0 {
					err = fmt.Errorf("search omitted the indexed fixture")
				}
				if multi && operation == "event search" {
					for _, row := range rows.Items {
						if row.Source != sources[i%len(sources)] || !strings.HasSuffix(row.SourceID, "-0") {
							err = fmt.Errorf("incorrect source or keyword match")
							break
						}
					}
				}
				elapsed := time.Since(start)
				if ctx.Err() != nil {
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
	if profile == "mixed-smoke" || profile == "multi-smoke" {
		phases = []phase{{"steady", 30, 200 * time.Millisecond}, {"burst", 225, time.Second / 15}}
	}
	if soak {
		batches := 43200
		if profile == "soak-smoke" {
			batches = 12
		}
		phases = []phase{{"soak", batches, 2 * time.Second}}
	}
	var intake []time.Duration
	for _, phase := range phases {
		if mixed && phase.label == "burst" {
			stop()
			worker.Wait()
		}
		start := time.Now()
		duration := time.Duration(phase.batches) * phase.every
		t.Logf("running %s workload for %s at %s", phase.label, duration, start.UTC().Format(time.RFC3339))
		var last map[string]int
		if soak {
			last = map[string]int{}
		}
		width := len(sources)
		for i := 0; i < phase.batches; i += width {
			deadline := start.Add(time.Duration(i) * phase.every)
			if wait := time.Until(deadline); wait > 0 {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(wait):
				}
			}
			timings := make([]time.Duration, width)
			failures := make([]error, width)
			var group sync.WaitGroup
			for offset := range width {
				submit := func() {
					before := time.Now()
					failures[offset] = sendBatch(phase.label, i+offset, 100)
					timings[offset] = time.Since(before)
				}
				if multi {
					group.Go(submit)
				} else {
					submit()
				}
			}
			group.Wait()
			for _, failure := range failures {
				if failure != nil {
					t.Fatal(failure)
				}
			}
			intake = append(intake, timings...)
			if soak && (i == 0 || (i+width)%30 == 0 || i+width == phase.batches) {
				samplesMu.Lock()
				t.Logf("progress utc=%s accepted=%d replayed=%d behind=%s first_error=%v", time.Now().UTC().Format(time.RFC3339), 100*(i+width), replays.Load(), max(time.Duration(0), time.Since(deadline)-time.Duration(width)*phase.every), readFailure)
				for op, timings := range samples {
					period := slices.Clone(timings[last[op]:])
					last[op] = len(timings)
					if len(period) > 0 {
						slices.Sort(period)
						t.Logf("%s: count=%d recent_p95=%s", op, len(timings), period[(95*len(period)+99)/100-1])
					}
				}
				samplesMu.Unlock()
			}
			if mixed && phase.label == "burst" && i+width == 15 {
				t.Log("restarting workers after 1,500 acknowledged events during outage")
				startWorkers()
			}
		}
		if soak {
			time.Sleep(time.Until(start.Add(duration)))
		}
		if elapsed := time.Since(start); elapsed > time.Duration(phase.batches)*phase.every+time.Second {
			t.Errorf("%s throughput fell behind schedule: %s", phase.label, elapsed)
		}
		t.Logf("accepted %d events in %s", phase.batches*100, time.Since(start))
	}

	if soak {
		stopReaders()
		readers.Wait()
	}
	// The offline reconciliation reads millions of rows. Limit the longer
	// timeout to this transaction, never the live API or workers.
	verify := func(fn func(pgx.Tx) error) error {
		return db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			if soak {
				if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='10min'"); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "SET LOCAL enable_nestloop=off"); err != nil {
					return err
				}
			}
			return fn(tx)
		})
	}
	slices.Sort(intake)
	t.Logf("batch p95 including serialization and retries %s, %d duplicate receipts", intake[(95*len(intake)+99)/100-1], replays.Load())
	if mixed {
		drain := time.Now()
		deadline := drain.Add(time.Minute)
		for iteration := 0; ; iteration++ {
			var pending, unchecked int
			err := verify(func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE processed_at IS NULL),count(*) FILTER (WHERE NOT behavior_checked) FROM omnitrix.events WHERE tenant=$1`, tenant).Scan(&pending, &unchecked)
			})
			if err != nil {
				t.Fatal(err)
			}
			if iteration%10 == 0 {
				t.Logf("drain: %d pending initial detection, %d pending behavior", pending, unchecked)
			}
			if pending == 0 && unchecked == 0 {
				t.Logf("all queues drained after %s", time.Since(drain))
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("%d events still pending detection or behavior after 60s", max(pending, unchecked))
				break
			}
			time.Sleep(time.Second)
		}
	}
	for _, phase := range phases {
		deadline := time.Now().Add(60 * time.Second)
		var events, alerts int
		var p95 float64
		for {
			err := verify(func(tx pgx.Tx) error {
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
		if mixed {
			var wrong int
			err := verify(func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `WITH expected AS (
      SELECT $2::text||'-'||(n/100)||'-'||(n%100) AS source_id, ($4::text[])[1+(n/100)%cardinality($4)] AS source, (n%10=0) AS matched
      FROM generate_series(0,$3::int-1) n
     )
     SELECT count(*) FROM expected x
     LEFT JOIN omnitrix.events e ON e.tenant=$1 AND e.source=x.source AND e.source_event_id=x.source_id
     LEFT JOIN omnitrix.alerts a ON a.tenant=$1 AND a.event_id=e.id
     WHERE e.id IS NULL OR e.processed_at IS NULL OR x.matched<>(a.id IS NOT NULL)
      OR (a.id IS NOT NULL AND (a.rule_id<>'819439c8-8be0-4d61-8616-b305f7215ab2' OR a.rule_version<>1 OR a.severity<>'high'))`, tenant, phase.label, phase.batches*100, sources).Scan(&wrong)
			})
			if err != nil || wrong != 0 {
				t.Errorf("%s: incorrect event/alert mappings %d, error %v", phase.label, wrong, err)
			}
		}
		t.Logf("%s: %d stored events, %d detections, p95 detection %.3fs", phase.label, events, alerts, p95)
		if events != phase.batches*100 || alerts != phase.batches*10 || p95 >= 60 {
			t.Errorf("%s detection acceptance gate failed", phase.label)
		}
	}
	stopReaders()
	readers.Wait()
	if soak || multi {
		var closed, wrong int
		err := verify(func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status<>'confirmed' OR revision<>3) FROM omnitrix.cases WHERE tenant=$1 AND id<>$2`, tenant, opened.ID).Scan(&closed, &wrong)
		})
		if err != nil || closed != len(samples["case workflow"]) || wrong != 0 {
			t.Errorf("case reconciliation failed: %d saved, %d incorrect, %v", closed, wrong, err)
		}
		t.Logf("case reconciliation: %d saved, %d incorrect", closed, wrong)
	}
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
		t.Logf("%s: %d samples, p95 %s", operation, len(values), p95)
		if p95 >= 500*time.Millisecond {
			t.Errorf("%s latency acceptance gate failed", operation)
		}
	}
}

func loadCaseWorkflow(ctx context.Context, base string, call func(context.Context, string, string, []byte, any) error) error {
	var queue page[alertRow]
	if err := call(ctx, "GET", base+"/alerts", nil, &queue); err != nil {
		return err
	}
	for _, alert := range queue.Items {
		if alert.CaseID != nil {
			continue
		}
		var c caseRow
		if err := call(ctx, "POST", base+"/alerts/"+alert.ID+"/case", []byte("{}"), &c); err != nil {
			return err
		}
		path := base + "/cases/" + c.ID
		for _, status := range []string{"investigating", "confirmed"} {
			body := fmt.Appendf(nil, `{"status":%q,"revision":%d,"note":"Synthetic load investigation"}`, status, c.Revision)
			if err := call(ctx, "PATCH", path, body, &c); err != nil {
				return err
			}
		}
		var persisted caseRow
		if err := call(ctx, "GET", path, nil, &persisted); err != nil {
			return err
		}
		if persisted.Status != "confirmed" || persisted.AlertID != alert.ID || persisted.Revision != c.Revision {
			return fmt.Errorf("case did not persist")
		}
		return nil
	}
	return fmt.Errorf("no unassigned alert available")
}
