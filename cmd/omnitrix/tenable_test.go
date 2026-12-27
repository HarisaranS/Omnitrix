package main

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type tenableTransport func(*http.Request) (*http.Response, error)

func (f tenableTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestTenableLifecycle(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	p := session{Tenant: fmt.Sprintf("tenable-%d", time.Now().UnixNano()), Subject: "tester"}
	var asset, id string
	db := func(fn func(pgx.Tx) error) {
		t.Helper()
		if e := s.db.transaction(ctx, p.Tenant, fn); e != nil {
			t.Fatal(e)
		}
	}
	db(func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "insert into omnitrix.assets(tenant,hostname,owner_name,criticality) values($1,'node.example.test','IT','critical') returning id::text", p.Tenant).Scan(&asset)
	})
	const uuid = "12345678-1234-4123-8123-123456789abc"
	now := time.Now().UTC()
	record := func(state string, d time.Duration) string {
		field := "last_found"
		if state == "FIXED" {
			field = "last_fixed"
		}
		return fmt.Sprintf(`{"asset":{"uuid":%q,"fqdn":"Node.Example.Test."},"plugin":{"id":123,"name":"Demo","cvss3_base_score":8.2},"port":{"port":443,"protocol":"TCP"},"state":%q,%q:%q}`, uuid, state, field, now.Add(d).Format(time.RFC3339Nano))
	}
	open := record("OPEN", -time.Hour)
	chunk := "[" + open + "," + open + "]"
	polls, chunks := 0, 0
	transport := tenableTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "cloud.tenable.com" || r.Header.Get("X-ApiKeys") != "fixture" {
			t.Fatal("request")
		}
		code := 200
		var body string
		switch r.Method + " " + r.URL.Path {
		case "POST /vulns/export":
			body = `{"export_uuid":"` + uuid + `"}`
		case "GET /vulns/export/" + uuid + "/status":
			polls++
			body = `{"status":"FINISHED","chunks_available":[7]}`
			if polls == 1 {
				body = `{"status":"PROCESSING"}`
			}
		case "GET /vulns/export/" + uuid + "/chunks/7":
			chunks++
			body = chunk
			if chunks == 1 {
				code = 429
			}
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	c := tenableClient{&http.Client{Transport: transport}, "fixture", time.Millisecond}
	sync := func() {
		t.Helper()
		if e := c.sync(ctx, s.db, p.Tenant, nil); e != nil {
			t.Fatal(e)
		}
	}
	check := func(state string, n int) {
		t.Helper()
		db(func(tx pgx.Tx) error {
			var got string
			var count, h int
			err := tx.QueryRow(ctx, `select id::text,state,count(*) over(),(select count(*) from omnitrix.finding_history where tenant=$1) from omnitrix.findings where tenant=$1 and asset_id=$2`, p.Tenant, asset).Scan(&id, &got, &count, &h)
			if err == nil && (count != 1 || got != state || h != n) {
				return fmt.Errorf("got %s count %d history %d", got, count, h)
			}
			return err
		})
	}
	sync()
	sync()
	check("open", 1)
	if e := c.sync(ctx, s.db, p.Tenant+"other", map[string]string{uuid: asset}); e == nil {
		t.Fatal("foreign asset")
	}
	patch := func(state string, n, want int) {
		req := httptest.NewRequest("PATCH", "/", strings.NewReader(fmt.Sprintf(`{"revision":%d,"owner":"Ops","due":"2030-01-01","state":%q,"note":"Patch installed"}`, n, state)))
		req.SetPathValue("id", id)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.saveFinding(w, req, p)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	patch("working", 1, 200)
	patch("review", 2, 200)
	patch("verified", 3, 409)
	chunk = "[]"
	sync()
	check("review", 3)
	chunk = "[" + record("FIXED", -time.Minute) + "]"
	sync()
	check("review", 3)
	chunk = "[" + record("FIXED", time.Second*4) + "]"
	sync()
	sync()
	check("verified", 4)
	chunk = "[" + open + "]"
	sync()
	check("verified", 4)
	chunk = "[" + record("REOPENED", time.Second*5) + "]"
	sync()
	check("open", 5)
	req := httptest.NewRequest("GET", "/", nil)
	req.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.findings(w, req, p)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "REOPENED") || !strings.Contains(w.Body.String(), "Ops") {
		t.Fatal(w.Code, w.Body)
	}
	patch("working", 5, 200)
	patch("review", 6, 200)
	chunk = "[" + record("OPEN", time.Second*10) + "]"
	sync()
	check("working", 8)
	chunk = strings.ReplaceAll(chunk, `"port":443`, `"port":8443`)
	sync()
	db(func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, "select count(*) from omnitrix.findings where tenant=$1", p.Tenant).Scan(&n)
		if n != 2 {
			t.Fatal("separate ports", n)
		}
		return err
	})
	var second string
	db(func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "insert into omnitrix.assets(tenant,hostname,owner_name,criticality) values($1,'another.example.test','IT','critical') returning id::text", p.Tenant).Scan(&second)
	})
	const other = "32145678-1234-4123-8123-123456789abc"
	chunk = strings.ReplaceAll(chunk, uuid, other)
	if e := c.sync(ctx, s.db, p.Tenant, nil); e == nil {
		t.Fatal("reused bound asset")
	}
	tick := func(job func(context.Context) error) error { return s.db.tenableTick(ctx, p.Tenant, 60, job) }
	health := func(who session, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.tenableHealth(w, httptest.NewRequest("GET", "/", nil), who)
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatal(w.Code, w.Body)
		}
	}
	if tick(func(context.Context) error { return fmt.Errorf("provider unavailable") }) == nil {
		t.Fatal("failed job")
	}
	health(p, `"failed"`)
	if err := tick(func(context.Context) error { t.Fatal("early retry"); return nil }); err != nil {
		t.Fatal(err)
	}
	db(func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "update omnitrix.tenable_schedule set next_run=now() where tenant=$1", p.Tenant)
		return err
	})
	job := func(ctx context.Context) error { return c.sync(ctx, s.db, p.Tenant, nil) }
	if tick(job) == nil {
		t.Fatal("unmatched")
	}
	health(p, other)
	health(session{Tenant: p.Tenant + "-empty"}, `"schedule":null`)
	link := func(who session, to string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"external_id":%q,"asset_id":%q,"fqdn":"node.example.test"}`, other, to)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.matchTenable(w, r, who)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	link(session{Tenant: p.Tenant + "other", Subject: "admin"}, second, 409)
	link(p, asset, 409)
	link(p, second, 200)
	link(p, second, 409)
	health(p, `"requested":true`)
	if err := tick(func(ctx context.Context) error {
		if err := tick(func(context.Context) error { t.Fatal("concurrent claim"); return nil }); err != nil {
			return err
		}
		return job(ctx)
	}); err != nil {
		t.Fatal(err)
	}
	health(p, `"healthy"`)
	db(func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, "select count(*) from omnitrix.findings where tenant=$1 and asset_id=$2", p.Tenant, second).Scan(&n)
		if n != 1 {
			t.Fatal("after resolution", n)
		}
		return err
	})
}
