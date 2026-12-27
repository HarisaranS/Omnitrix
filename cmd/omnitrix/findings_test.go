package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestFindingQueue(t *testing.T) {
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
	p := session{Tenant: fmt.Sprintf("findings-%d", time.Now().UnixNano()), Subject: "tester"}
	var asset string
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO omnitrix.assets(tenant,hostname,owner_name,criticality) VALUES($1,'server','IT','critical') RETURNING id::text`, p.Tenant).Scan(&asset); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.findings(tenant,asset_id,reference,title,component,cvss,exploited,owner_name,due)
 SELECT $1,$2,i::text,'Minor','Service',1,false,'IT',current_date+5 FROM generate_series(1,30)i`, p.Tenant, asset)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	create := func(space, ref string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"asset_id":%q,"reference":%q,"title":"Critical update","component":"Service","cvss":10,"exploited":true,"owner":"Ops","due":"2020-01-01","note":"Update required"}`, asset, ref)
		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.saveFinding(w, req, session{Tenant: space, Subject: "tester"})
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	create(p.Tenant+"other", "Top", 404)
	create(p.Tenant, "Top", 201)
	create(p.Tenant, "TOP", 409)
	type result struct {
		Items []struct {
			ID        string
			Risk      int
			Reference string
		}
		Total, Overdue, Urgent int
		Next                   string
	}
	read := func(q string) result {
		t.Helper()
		w := httptest.NewRecorder()
		s.findings(w, httptest.NewRequest("GET", "/?"+q, nil), p)
		var b result
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return b
	}
	first := read("")
	if len(first.Items) != 25 || first.Total != 31 || first.Items[0].Risk != 100 || first.Next == "" || first.Urgent != 1 || first.Overdue != 1 {
		t.Fatal(first)
	}
	second := read("after=" + first.Next)
	if len(second.Items) != 6 || second.Next != "" {
		t.Fatal(second)
	}
	seen := map[string]bool{}
	for _, item := range append(first.Items, second.Items...) {
		if item.ID == "" || seen[item.ID] {
			t.Fatalf("duplicate or missing finding ID on paginated results: %q", item.ID)
		}
		seen[item.ID] = true
	}
	first20 := read("limit=20")
	second20 := read("limit=20&after=" + first20.Next)
	if len(first20.Items) != 20 || first20.Next == "" || len(second20.Items) != 11 || second20.Next != "" {
		t.Fatalf("unexpected 20-finding pages: %d, %d", len(first20.Items), len(second20.Items))
	}
	order := append(first.Items, second.Items...)
	for i, item := range append(first20.Items, second20.Items...) {
		if item.ID != order[i].ID {
			t.Fatalf("page size changed risk ordering at offset %d", i)
		}
	}
	if first20.Total != 31 || second20.Total != 31 || second20.Urgent != 1 || second20.Overdue != 1 {
		t.Fatal("queue totals must reflect all matching findings")
	}
	if filtered := read("limit=20&q=Minor"); len(filtered.Items) != 20 || filtered.Total != 30 {
		t.Fatal("findings filter must apply before the page limit")
	}
	w := httptest.NewRecorder()
	s.findings(w, httptest.NewRequest("GET", "/?limit=51", nil), p)
	if w.Code != 400 {
		t.Fatalf("invalid page size returned HTTP %d", w.Code)
	}
	for _, view := range []string{"", "summary"} {
		req := httptest.NewRequest("GET", "/?view="+view, nil)
		req.SetPathValue("id", first.Items[0].ID)
		w := httptest.NewRecorder()
		s.findings(w, req, p)
		var body map[string]json.RawMessage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || (body["history"] != nil) != (view == "") {
			t.Fatalf("unexpected finding projection %q: HTTP %d %s", view, w.Code, w.Body)
		}
		w = httptest.NewRecorder()
		s.findings(w, req, session{Tenant: p.Tenant + "other", Subject: p.Subject})
		if w.Code != 404 {
			t.Fatalf("finding projection crossed tenant boundary: HTTP %d", w.Code)
		}
	}
	if b := read("state=overdue&q=ops"); b.Total != 1 || b.Items[0].Reference != "Top" {
		t.Fatal(b)
	}
	if b := read("state=verified"); b.Total != 0 {
		t.Fatal(b)
	}
}
