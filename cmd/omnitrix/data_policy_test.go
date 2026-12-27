package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWorkspaceDataPolicy(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE to exercise workspace data policies")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	a := fmt.Sprintf("policy-a-%d", time.Now().UnixNano())
	b := strings.Replace(a, "-a-", "-b-", 1)
	tokenA, tokenB := "fixture-data-policy-collector-one", "fixture-data-policy-collector-two"
	digest := func(token string) string {
		sum := sha256.Sum256([]byte(token))
		return hex.EncodeToString(sum[:])
	}
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{
		"tenants":[%q,%q],
		"collectors":[{"tenant":%q,"source":"fixture","sha256":%q},{"tenant":%q,"source":"fixture","sha256":%q}],
		"memberships":[{"subject":"alice","tenant":%q,"role":"analyst","tenant_admin":true},
		{"subject":"bob","tenant":%q,"role":"analyst","tenant_admin":true}]
	}`, a, b, a, digest(tokenA), b, digest(tokenB), a, b)))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	storage := &eventArchive{root: root}
	app := server{db: store{pool}, config: cfg, proxySecret: "local-workspace-policy-fixture", archive: storage}
	httpServer := httptest.NewServer(app.routes(http.NotFoundHandler()))
	defer httpServer.Close()
	req := func(method, path, subject, token, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, httpServer.URL+"/api/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return nil
		}
		r.Header.Set("X-Omnitrix-Proxy-Secret", app.proxySecret)
		r.Header.Set("X-Omnitrix-Subject", subject)
		r.Header.Set("X-Omnitrix-Request", "analyst-console")
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response, err := httpServer.Client().Do(r)
		if err != nil {
			t.Error(err)
			return nil
		}
		return response
	}
	check := func(response *http.Response, status int) {
		t.Helper()
		if response == nil {
			t.Fatal("request failed")
		}
		defer response.Body.Close()
		if response.StatusCode != status {
			t.Fatalf("HTTP %d, wanted %d", response.StatusCode, status)
		}
	}
	path := func(tenant string) string { return "tenants/" + tenant + "/setup/data-policy" }
	read := func(tenant, subject string) dataPolicyView {
		t.Helper()
		response := req("GET", path(tenant), subject, "", "")
		if response == nil {
			t.Fatal("read failed")
		}
		defer response.Body.Close()
		var data dataPolicyView
		if err := json.NewDecoder(response.Body).Decode(&data); err != nil || response.StatusCode != 200 {
			t.Fatalf("policy read: %d, %v", response.StatusCode, err)
		}
		return data
	}
	set := func(tenant, subject string, policy string) {
		t.Helper()
		check(req("PUT", path(tenant), subject, "", policy), 200)
	}
	const capped = `{"daily_events":1,"daily_bytes":0,"retention_days":1}`
	check(req("PUT", path(b), "alice", "", capped), 403)
	set(a, "alice", capped)
	set(a, "alice", capped)
	set(b, "bob", `{"daily_events":0,"daily_bytes":1,"retention_days":30}`)
	const event = `{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":1}`
	submit := func(token, id string) *http.Response {
		return req("POST", "ingest/events", "", token, fmt.Sprintf(`{"records":[{"id":%q,"event":%s,"raw":{"fixture":true}}]}`, id, event))
	}
	check(submit(tokenB, "same"), 429)
	set(b, "bob", `{"daily_events":0,"daily_bytes":0,"retention_days":30}`)
	check(submit(tokenB, "same"), 200)

	type outcome struct {
		id       string
		response *http.Response
	}
	outcomes := make(chan outcome, 2)
	var workers sync.WaitGroup
	for _, id := range []string{"same", "second"} {
		workers.Go(func() { outcomes <- outcome{id, submit(tokenA, id)} })
	}
	workers.Wait()
	close(outcomes)
	var accepted string
	blocked := 0
	for result := range outcomes {
		if result.response == nil {
			t.Fatal("concurrent intake request failed")
		}
		switch result.response.StatusCode {
		case 200:
			accepted = result.id
		case 429:
			blocked++
			if result.response.Header.Get("Retry-After") == "" {
				t.Error("quota response missing Retry-After")
			}
		default:
			t.Errorf("unexpected intake status %d", result.response.StatusCode)
		}
		result.response.Body.Close()
	}
	if accepted == "" || blocked != 1 {
		t.Fatalf("wanted one accepted batch and one rejected batch, got %q and %d", accepted, blocked)
	}
	check(submit(tokenA, accepted), 200)
	meterA, meterB := read(a, "alice"), read(b, "bob")
	if meterA.Usage.Events != 1 || meterB.Usage.Events != 1 || meterA.Usage.Bytes == 0 ||
		meterA.Usage.Bytes != meterB.Usage.Bytes || meterA.Policy.RetentionDays != 1 || meterB.Policy.RetentionDays != 30 {
		t.Fatalf("unexpected workspace policies or meters: %+v %+v", meterA, meterB)
	}

	for _, tenant := range []string{a, b} {
		err := app.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.events (tenant,source,source_event_id,normalized,received_at,processed_at,raw)
				SELECT $1,'fixture',id,$2::jsonb,now()-interval '2 days',CASE WHEN id <> 'pending' THEN now() END,$3
				FROM unnest(ARRAY['old','pinned','pending','case-linked']) ids(id)`, tenant, event, []byte(`{"number":9007199254740993}`)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity)
				SELECT tenant,id,gen_random_uuid(),1,'Evidence fixture','high' FROM omnitrix.events
				WHERE tenant=$1 AND source_event_id='pinned'`, tenant)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `WITH created AS (
				INSERT INTO omnitrix.cases (tenant,alert_id)
				SELECT tenant,id FROM omnitrix.alerts WHERE tenant=$1 LIMIT 1 RETURNING tenant,id
			) INSERT INTO omnitrix.case_activity (tenant,case_id,kind,event_id)
				SELECT c.tenant,c.id,'event_linked',e.id FROM created c
				JOIN omnitrix.events e ON e.tenant=c.tenant AND e.source_event_id='case-linked'`, tenant)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := app.db.expireTenantEvents(ctx, a, nil); err == nil {
		t.Fatal("retention must refuse to delete without cold storage")
	}
	for _, target := range []struct {
		tenant  string
		expired int64
		changes int
	}{{a, 1, 1}, {b, 0, 2}} {
		count, err := app.db.expireTenantEvents(ctx, target.tenant, storage)
		if err != nil || count != target.expired {
			t.Fatalf("retention sweep: got %d, %v, want %d", count, err, target.expired)
		}
		err = app.db.transaction(ctx, target.tenant, func(tx pgx.Tx) error {
			var retained, audited, swept int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.events WHERE source_event_id IN ('old','pinned','pending','case-linked')`).Scan(&retained); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='setup.data_policy_changed'),
				count(*) FILTER (WHERE action='events.archived') FROM omnitrix.audit`).Scan(&audited, &swept); err != nil {
				return err
			}
			if retained != 4-int(target.expired) || audited != target.changes || swept != int(target.expired) {
				return fmt.Errorf("unexpected retention/audit counts: retained=%d policy changes=%d sweeps=%d", retained, audited, swept)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if after := read(a, "alice"); after.Usage != meterA.Usage {
		t.Fatalf("retention changed historic usage: %+v %+v", after.Usage, meterA.Usage)
	}

	// B's longer policy left its matching source event in hot storage. An
	// unavailable archive must keep it there even after shortening retention.
	set(b, "bob", `{"daily_events":0,"daily_bytes":0,"retention_days":1}`)
	unavailable, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	unavailable.Close()
	if _, err := app.db.expireTenantEvents(ctx, b, &eventArchive{root: unavailable}); err == nil {
		t.Fatal("storage failure must stop expiry")
	}
	if err := app.db.transaction(ctx, b, func(tx pgx.Tx) error {
		var retained bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.events WHERE source_event_id='old')`).Scan(&retained)
		if err == nil && !retained {
			return errors.New("storage failure removed the hot event")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if count, err := app.db.expireTenantEvents(ctx, b, storage); err != nil || count != 1 {
		t.Fatalf("archive retry: %d, %v", count, err)
	}
	if count, err := app.db.expireTenantEvents(ctx, b, storage); err != nil || count != 0 {
		t.Fatalf("repeated archive: %d, %v", count, err)
	}

	list := func(tenant, subject string) archiveEntry {
		t.Helper()
		response := req("GET", "tenants/"+tenant+"/event-archive?limit=20", subject, "", "")
		defer response.Body.Close()
		var result page[archiveEntry]
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil || response.StatusCode != 200 ||
			len(result.Items) != 1 || result.Items[0].SourceID != "old" || result.Next != "" {
			t.Fatalf("unexpected archive list: %+v, HTTP %d, %v", result, response.StatusCode, err)
		}
		return result.Items[0]
	}
	entryA, entryB := list(a, "alice"), list(b, "bob")
	if entryA.ID == entryB.ID {
		t.Fatal("workspaces exposed the same archive entry")
	}
	check(req("GET", "tenants/"+b+"/event-archive", "alice", "", ""), 403)
	check(req("GET", "tenants/"+a+"/event-archive?limit=0", "alice", "", ""), 400)
	for _, fixture := range []struct {
		tenant, subject, ownID, foreignID string
	}{{a, "alice", entryA.ID, entryB.ID}, {b, "bob", entryB.ID, entryA.ID}} {
		eventPath := "tenants/" + fixture.tenant + "/events/"
		check(req("GET", eventPath+fixture.foreignID, fixture.subject, "", ""), 404)
		response := req("GET", eventPath+fixture.ownID, fixture.subject, "", "")
		var result struct {
			ID         string    `json:"id"`
			Raw        string    `json:"raw"`
			ArchivedAt time.Time `json:"archived_at"`
		}
		err := json.NewDecoder(response.Body).Decode(&result)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || result.ID != fixture.ownID ||
			result.ArchivedAt.IsZero() || result.Raw != `{"number":9007199254740993}` {
			t.Fatalf("unexpected archive retrieval: %+v, HTTP %d, %v", result, response.StatusCode, err)
		}
		for view, want := range map[string]string{"summary": "", "raw": result.Raw} {
			res := req("GET", eventPath+fixture.ownID+"?view="+view, fixture.subject, "", "")
			var projected struct {
				Raw string `json:"raw"`
			}
			err := json.NewDecoder(res.Body).Decode(&projected)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || projected.Raw != want {
				t.Fatalf("wrong archived %s projection, HTTP %d: %v", view, res.StatusCode, err)
			}
		}
		err = app.db.transaction(ctx, fixture.tenant, func(tx pgx.Tx) error {
			var reads int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.audit
				WHERE action='archive.event_retrieved' AND actor=$1 AND resource=$2`, (session{Subject: fixture.subject}).actor(), fixture.ownID).Scan(&reads); err != nil {
				return err
			}
			if reads != 3 {
				return fmt.Errorf("expected three scoped archive read audits, got %d", reads)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	files, err := fs.ReadDir(root.FS(), a)
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected archive directory contents: %v, %v", files, err)
	}
	if err := root.WriteFile(filepath.Join(a, files[0].Name()), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	check(req("GET", "tenants/"+a+"/events/"+entryA.ID, "alice", "", ""), 503)
}

// Independent collectors may use identical provider IDs. Concurrent retries
// must match only their own source and must never increment the meter twice.
func TestConcurrentCollectorAccounting(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store{pool}
	tenant := fmt.Sprintf("parallel-%d", time.Now().UnixNano())
	const sources = 5
	const copies = 4
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range sources {
		for j := range copies {
			group.Go(func() {
				source := fmt.Sprintf("fixture-%d", i)
				rows := make([]json.RawMessage, 20)
				for k := range rows {
					id := k
					if j%2 != 0 {
						id = len(rows) - k - 1
					}
					rows[k] = json.RawMessage(fmt.Sprintf(`{"id":"shared-%d","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":1,"actor":%q}}`, id, source))
				}
				<-start
				results, e := db.ingest(ctx, collector{Source: source, Tenant: tenant}, rows)
				if e != nil || len(results) != len(rows) {
					t.Errorf("%s intake: %v, results %d", source, e, len(results))
					return
				}
				for _, r := range results {
					if r.Status != "accepted" && r.Status != "duplicate" {
						t.Errorf("%s unexpected result %s", source, r.Status)
					}
				}
			})
		}
	}
	close(start)
	group.Wait()
	err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var count, matched, metered int
		err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE entity_actor=source),
 (SELECT sum(accepted_events) FROM omnitrix.tenant_ingestion_daily WHERE tenant=$1)
 FROM omnitrix.events WHERE tenant=$1`, tenant).Scan(&count, &matched, &metered)
		if err == nil && (count != sources*20 || matched != count || metered != count) {
			return fmt.Errorf("stored %d matched %d metered %d", count, matched, metered)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Release the competing transaction only after PostgreSQL has rejected the
// first accounting lock. This exercises a real rollback without a timing race.
type intakeLockTrace struct {
	onTimeout func()
}

func (t *intakeLockTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (t *intakeLockTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	var pg *pgconn.PgError
	if errors.As(d.Err, &pg) && pg.Code == "55P03" {
		t.onTimeout()
	}
}

func TestIntakeAccountingLockRecovery(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tenant := fmt.Sprintf("retry-%d", time.Now().UnixNano())
	blocker, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close(ctx)
	tx, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = lockAccounting(ctx, tx, tenant); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "100ms"
	attempts := 0
	cfg.ConnConfig.Tracer = &intakeLockTrace{func() {
		attempts++
		if err := tx.Rollback(ctx); err != nil {
			t.Error(err)
		}
	}}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store{pool}
	input := []json.RawMessage{json.RawMessage(`{"id":"once","event":{"schema_version":"1.3.0","time":1760000000000,"class_uid":3002,"activity_id":1,"status_id":1}}`)}
	for _, want := range []string{"accepted", "duplicate"} {
		result, err := db.ingest(ctx, collector{Tenant: tenant, Source: "fixture"}, input)
		if err != nil || len(result) != 1 || result[0].Status != want {
			t.Fatalf("want %s got %v %v", want, result, err)
		}
	}
	if attempts != 1 {
		t.Fatalf("expected one timeout, got %d", attempts)
	}
	err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var events, meter, audits int
		err := tx.QueryRow(ctx, `SELECT count(*),(SELECT sum(accepted_events) FROM omnitrix.tenant_ingestion_daily WHERE tenant=$1),
 (SELECT count(*) FROM omnitrix.audit WHERE tenant=$1 AND action='events.accepted') FROM omnitrix.events WHERE tenant=$1`, tenant).Scan(&events, &meter, &audits)
		if err == nil && (events != 1 || meter != 1 || audits != 1) {
			return fmt.Errorf("events=%d meter=%d audit=%d", events, meter, audits)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
