package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAssetDiscovery(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	p := session{Tenant: fmt.Sprintf("asset-%d", time.Now().UnixNano()), Subject: "admin"}
	insert := func(space, host string) string {
		t.Helper()
		var id string
		err := s.db.transaction(ctx, space, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO omnitrix.events(tenant,source,source_event_id,normalized)
 VALUES ($1,'endpoint',$2,jsonb_build_object('endpoint',jsonb_build_object('devices',
 jsonb_build_array(jsonb_build_object('name',$2::text),jsonb_build_object('name',$2::text))))) RETURNING id::text`, space, host).Scan(&id)
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	insert(p.Tenant, "Laptop")
	id := insert(p.Tenant, "laptop")
	foreign := insert(p.Tenant+"-other", "foreign")
	s.proxySecret = "discovery-local-fixture-only"
	s.config.bySubject = map[string]map[string]string{"reader": {p.Tenant: "viewer"}}
	router := s.routes(http.NotFoundHandler())
	checkAccess := func(method, suffix string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, "/api/v1/tenants/"+p.Tenant+"/asset-discoveries"+suffix, nil)
		r.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		r.Header.Set("X-Omnitrix-Subject", "reader")
		r.Header.Set("X-Omnitrix-Request", "analyst-console")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d, want %d", method, w.Code, want)
		}
	}
	checkAccess("GET", "", 200)
	checkAccess("POST", "/"+id, 403)
	list := func() []discoveredHost {
		t.Helper()
		w := httptest.NewRecorder()
		s.discoverAssets(w, httptest.NewRequestWithContext(ctx, "GET", "/", nil), p)
		var body struct{ Items []discoveredHost }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return body.Items
	}
	if items := list(); len(items) != 1 || items[0].Observations != 2 || items[0].Event != id {
		t.Fatal(items)
	}
	save := func(event, host string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader(fmt.Sprintf(`{"hostname":%q,"owner":"IT","criticality":"high"}`, host)))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("event", event)
		s.saveAsset(w, r, p)
		return w.Code
	}
	if save(foreign, "foreign") != 404 || save(id, "invented") != 404 {
		t.Fatal("unverified hostname accepted")
	}
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- save(id, "laptop") }()
	}
	a, b := <-results, <-results
	if !(a == 201 && b == 409 || a == 409 && b == 201) {
		t.Fatal(a, b)
	}
	if items := list(); len(items) != 0 {
		t.Fatal(items)
	}
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var links, actions int
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM omnitrix.asset_events WHERE tenant=$1 AND event_id=$2),
 (SELECT count(DISTINCT action) FROM omnitrix.audit WHERE tenant=$1 AND action IN ('asset.created','asset.event_linked'))`, p.Tenant, id).Scan(&links, &actions)
		if err == nil && (links != 1 || actions != 2) {
			return fmt.Errorf("links %d actions %d", links, actions)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestContinuousDeviceInventory(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	p := session{Tenant: fmt.Sprintf("devices-%d", time.Now().UnixNano()), Subject: "admin"}
	run := func(fn func(pgx.Tx) error) {
		t.Helper()
		if err := s.db.transaction(ctx, p.Tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	add := func(source, provider, external, host string, stamp int) {
		t.Helper()
		run(func(tx pgx.Tx) error {
			device := map[string]string{"id": external, "name": host, "platform": "Linux"}
			payload := map[string]any{"time": stamp * 1000, "endpoint": map[string]any{"provider_tenant_id": provider, "devices": []any{device, device}}}
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.events(tenant,source,source_event_id,normalized,received_at,processed_at)
 VALUES ($1,$2,$3,$4,now()-interval '3 days',now()) ON CONFLICT DO NOTHING`, p.Tenant, source, fmt.Sprint(provider, external, stamp), payload)
			return err
		})
	}
	list := func() []discoveredHost {
		t.Helper()
		w := httptest.NewRecorder()
		s.discoverAssets(w, httptest.NewRequestWithContext(ctx, "GET", "/", nil), p)
		var body page[discoveredHost]
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return body.Items
	}
	add("onboarding-test", "org", "one", "test", 50)
	add("sensor", "org", "one", "desktop", 100)
	first := list()[0]
	add("sensor", "org", "one", "changed", 200)
	add("sensor", "org", "one", "stale", 60)
	add("sensor", "org", "one", "changed", 200)
	d := list()[0]
	if d.ID != first.ID || d.Hostname != "changed" || d.Observations != 3 || d.FirstSeen.Unix() != 60 || d.LastSeen.Unix() != 200 {
		t.Fatal(d)
	}
	add("sensor", "org", "two", "changed", 201)
	add("second", "org", "one", "changed", 202)
	add("sensor", "other", "one", "changed", 203)
	if len(list()) != 4 {
		t.Fatal("identity collision", list())
	}
	register := func(host discoveredHost) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, "POST", "/?device="+host.ID, strings.NewReader(`{"hostname":"changed","owner":"Engineering","criticality":"critical"}`))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("event", host.Snapshot)
		s.saveAsset(w, r, p)
		return w
	}
	stale := d
	stale.Snapshot = first.Snapshot
	if w := register(stale); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	w := register(d)
	var asset assetRow
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &asset) != nil {
		t.Fatal(w.Code, w.Body)
	}
	add("sensor", "org", "one", "renamed", 300)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	run(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.tenant_data_policy VALUES ($1,0,0,1)`, p.Tenant); err != nil {
			return err
		}
		n, err := archiveExpired(ctx, tx, &eventArchive{root: root}, p.Tenant, 1)
		if err == nil && n != 8 {
			return fmt.Errorf("archived %d events", n)
		}
		return err
	})
	w = httptest.NewRecorder()
	r := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
	r.SetPathValue("id", asset.ID)
	s.assetDetail(w, r, p)
	var detail struct {
		Asset  assetRow
		Device *discoveredHost
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Device == nil {
		t.Fatal(w.Code, w.Body)
	}
	if detail.Device.ID != first.ID || detail.Device.Event != "" || detail.Device.Observations != 4 || detail.Device.Hostname != "renamed" ||
		detail.Asset.Owner != "Engineering" || detail.Asset.Criticality != "critical" || detail.Asset.Hostname != "changed" {
		t.Fatal(w.Body)
	}
	remaining := list()
	if len(remaining) != 3 || remaining[0].Event != "" {
		t.Fatal(remaining)
	}
	if w := register(remaining[0]); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestAssetInventorySearch(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	tenant := fmt.Sprintf("asset-search-%d", time.Now().UnixNano())
	for _, workspace := range []string{tenant, tenant + "-other"} {
		err := s.db.transaction(ctx, workspace, func(tx pgx.Tx) error {
			owner := "Finance % IT"
			if workspace != tenant {
				owner = "Foreign owner"
			}
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.assets(tenant,id,hostname,ip,owner_name,criticality)
				SELECT $1,('00000000-0000-4000-8000-'||lpad(to_hex(n),12,'0'))::uuid,
				'host-'||n,NULL,'Operations','low' FROM generate_series(1,$2::int) n
				UNION ALL SELECT $1,'ffffffff-ffff-4fff-8fff-ffffffffffff'::uuid,'Vault',
				'2001:db8::25'::inet,$3,'critical'`, workspace, pageSize+1, owner)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	searchPage := func(path string, want int) page[assetRow] {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, "GET", path, nil)
		res := httptest.NewRecorder()
		s.listAssets(res, req, session{Tenant: tenant})
		if res.Code != want {
			t.Fatal(res.Code, res.Body)
		}
		var result page[assetRow]
		if want == 200 {
			if err := json.Unmarshal(res.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	search := func(path string, want int) []assetRow { return searchPage(path, want).Items }
	if items := search("/assets", 200); len(items) != pageSize || items[len(items)-1].Hostname == "Vault" {
		t.Fatal("fixture did not place the target beyond the first page")
	}
	for _, path := range []string{"/assets?q=FINANCE+%25&criticality=critical", "/assets?q=2001:0db8:0:0:0:0:0:25"} {
		if items := search(path, 200); len(items) != 1 || items[0].Hostname != "Vault" {
			t.Fatalf("wrong search results: %+v", items)
		}
	}
	if len(search("/assets?q=Foreign", 200)) != 0 {
		t.Fatal("cross-workspace result")
	}
	seenAssets := make(map[string]bool)
	afterAsset := ""
	for _, size := range []int{20, 20, 11} {
		result := searchPage("/assets?limit=20&criticality=low&after="+afterAsset, 200)
		if len(result.Items) != size || (result.Next != "") != (size == 20) {
			t.Fatalf("unexpected asset page size or cursor: %d, %q", len(result.Items), result.Next)
		}
		for _, item := range result.Items {
			if seenAssets[item.ID] || item.Criticality != "low" {
				t.Fatalf("unexpected filtered asset: %+v", item)
			}
			seenAssets[item.ID] = true
		}
		afterAsset = result.Next
	}
	search("/assets?limit=51", 400)
	search("/assets?criticality=bogus", 400)
	search("/assets?q=%00", 400)
	for _, view := range []string{"overview", "device", "evidence"} {
		req := httptest.NewRequestWithContext(ctx, "GET", "/assets/target?view="+view, nil)
		req.SetPathValue("id", "ffffffff-ffff-4fff-8fff-ffffffffffff")
		res := httptest.NewRecorder()
		s.assetDetail(res, req, session{Tenant: tenant})
		var result map[string]json.RawMessage
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &result) != nil || result["asset"] == nil {
			t.Fatalf("bad asset projection %s: HTTP %d %s", view, res.Code, res.Body)
		}
		if (result["evidence"] != nil) != (view == "evidence") {
			t.Fatalf("unexpected evidence projection for view %s", view)
		}
		req.SetPathValue("id", "ffffffff-ffff-4fff-8fff-fffffffffff0")
		res = httptest.NewRecorder()
		s.assetDetail(res, req, session{Tenant: tenant})
		if res.Code != 404 {
			t.Fatalf("expected missing asset, got %d", res.Code)
		}
	}

	const eventID = "00000000-0000-4000-8000-000000000001"
	const assetID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	// Retain an identical event ID in each tenant with different evidence.
	for _, workspace := range []string{tenant, tenant + "-other"} {
		err := s.db.transaction(ctx, workspace, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.events(tenant,id,source,source_event_id,normalized)
				VALUES ($1,$2,'search-fixture','event','{"class_uid":3002}')`, workspace, eventID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, method := range []string{"PUT", "PUT", "DELETE", "DELETE"} {
		req := httptest.NewRequestWithContext(ctx, method, "/", nil)
		req.SetPathValue("id", assetID)
		req.SetPathValue("event", eventID)
		res := httptest.NewRecorder()
		s.changeAssetEvidence(res, req, session{Tenant: tenant, Subject: "analyst"})
		if res.Code != 200 {
			t.Fatalf("%s asset link: %d %s", method, res.Code, res.Body)
		}
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var linked, unlinked int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='asset.event_linked'),
			count(*) FILTER (WHERE action='asset.event_unlinked') FROM omnitrix.audit WHERE tenant=$1 AND resource=$2`,
			tenant, assetID).Scan(&linked, &unlinked); err != nil {
			return err
		}
		if linked != 1 || unlinked != 1 {
			return fmt.Errorf("unexpected audit counts: %d linked, %d unlinked", linked, unlinked)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

}
