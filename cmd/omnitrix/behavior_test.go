package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestBehaviorModel(t *testing.T) {
	h := time.Date(2026, 1, 31, 4, 0, 0, 0, time.UTC)
	var obs []observation
	for i := 1; i <= 6; i++ {
		obs = append(obs, observation{At: h.AddDate(0, 0, -i), Activity: "3002/1"})
	}
	ordinary := append(obs, observation{At: h, Activity: "3002/1"})
	if score, a := scoreBehavior("user", h, ordinary, false); score != 0 || a.Learning || a.Peak != 1 || a.Hours[4] != 6 {
		t.Fatal(score, a)
	}
	for i := 0; i < 6; i++ {
		obs = append(obs, observation{At: h.Add(time.Hour), Activity: "3002/2", Adverse: true})
	}
	for _, kind := range []string{"user", "device"} {
		score, a := scoreBehavior(kind, h.Add(time.Hour), obs, false)
		total := 0
		for _, reason := range a.Reasons {
			total += reason.Points
		}
		if score != 100 || score != total || a.History != 6 || a.Observed != 6 {
			t.Fatal(score, a)
		}
		if score, a := scoreBehavior(kind, h.Add(time.Hour), obs[3:], true); score != 0 || !a.Learning || !a.Limited {
			t.Fatal(score, a)
		}
	}
}

func TestBehaviorIsolation(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	tenant := fmt.Sprintf("behavior-%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	insert := func(space string, history bool) {
		t.Helper()
		err := s.db.transaction(ctx, space, func(tx pgx.Tx) error {
			for i := 1; i <= 6; i++ {
				at := now.Add(time.Duration(i) * time.Minute)
				if history {
					at = now.AddDate(0, 0, -i-2).Add(4 * time.Hour)
				}
				for _, device := range []bool{false, true} {
					event := map[string]any{"time": at.UnixMilli(), "actor": "ada", "class_uid": 3002, "activity_id": 1, "status_id": 2}
					if history {
						event["status_id"] = 1
					}
					if device {
						severity := "high"
						if history {
							severity = "low"
						}
						event["class_uid"] = 2004
						event["endpoint"] = map[string]any{"provider_tenant_id": "contoso", "devices": []any{map[string]any{"id": "host01"}}, "severity": severity}
					}
					_, err := tx.Exec(ctx, `INSERT INTO omnitrix.events(tenant,source,source_event_id,normalized,processed_at) VALUES ($1,'input',$2,$3,now())`, space, fmt.Sprintf("%v-%v-%d", device, history, i), event)
					if err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(space string) {
		t.Helper()
		if _, err := s.evaluateBehavior(ctx, space, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(space, query string) []behaviorRow {
		t.Helper()
		w := httptest.NewRecorder()
		s.behavior(w, httptest.NewRequest("GET", "/behavior"+query, nil), session{Tenant: space, Subject: "analyst"})
		var page page[behaviorRow]
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return page.Items
	}
	insert(tenant, false)
	insert(tenant+"b", false)
	run(tenant)
	run(tenant + "b")
	if len(read(tenant, "?state=learning")) != 2 {
		t.Fatal("cold start")
	}
	insert(tenant, true)
	run(tenant)
	run(tenant)
	rows := read(tenant, "?state=alerted")
	if len(rows) != 2 || len(read(tenant+"b", "?state=alerted")) != 0 {
		t.Fatal("tenant isolation", rows)
	}
	for _, r := range rows {
		if r.Score != 90 || r.Alert == nil || len(r.Evidence) != 6 || r.Assessment.History != 6 {
			t.Fatalf("%+v", r)
		}
		if len(read(tenant, "?alert="+*r.Alert)) != 1 || len(read(tenant+"b", "?alert="+*r.Alert)) != 0 {
			t.Fatal("cross-tenant drilldown")
		}
	}
	for _, row := range rows {
		readProfile := func(space string, canReadAssets bool, want int) entityRiskProfile {
			t.Helper()
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/", nil)
			req.SetPathValue("id", row.ID)
			p := session{Tenant: space, Subject: "analyst"}
			if canReadAssets {
				p.Scopes = []string{assetsRead}
			}
			s.entityRisk(w, req, p)
			var profile entityRiskProfile
			if w.Code != want || json.Unmarshal(w.Body.Bytes(), &profile) != nil {
				t.Fatal(w.Code, w.Body)
			}
			return profile
		}
		readProfile(tenant+"b", true, 404)
		if got := readProfile(tenant, true, 200); got.Score != 36 || got.Events != 6 {
			t.Fatal(got)
		}
		event := row.Evidence[0].ID
		err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			var asset, alert string
			if err := tx.QueryRow(ctx, `INSERT INTO omnitrix.assets(tenant,hostname,owner_name,criticality)
    VALUES($1,'host01','Finance','critical') RETURNING id::text`, tenant).Scan(&asset); err != nil {
				return err
			}
			if row.Kind == "device" {
				if _, err := tx.Exec(ctx, `UPDATE omnitrix.devices SET asset_id=$2 WHERE tenant=$1 AND identity_key='id:host01'`, tenant, asset); err != nil {
					return err
				}
			} else if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.asset_events VALUES($1,$2,$3)`, tenant, asset, event); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.event_ioc_matches(tenant,event_id,kind,value,feed,confidence,fields)
    VALUES($1,$2,'domain','example.test','one',100,'{domain}'),($1,$2,'domain','example.test','two',50,'{domain}')`, tenant, event); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO omnitrix.alerts(tenant,event_id,rule_id,rule_version,title,severity)
    VALUES ($1,$2,gen_random_uuid(),1,'fixture','critical') RETURNING id::text`, tenant, event).Scan(&alert); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.cases(tenant,alert_id,status) VALUES ($1,$2,'confirmed')`, tenant, alert)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := readProfile(tenant, true, 200); got.Score != 96 || len(got.Factors) != 5 || got.Factors[3].Case == "" || got.Factors[1].Alert == "" {
			t.Fatal(got)
		}
		if got := readProfile(tenant, false, 200); got.Score != 86 || got.Factors[4].Reason != "Asset read permission required" {
			t.Fatal(got)
		}
	}
	if len(read(tenant, "?kind=device&entity=host01")) != 1 {
		t.Fatal("device filter")
	}
	w := httptest.NewRecorder()
	s.behavior(w, httptest.NewRequest("GET", "/behavior?view=queue&state=alerted&limit=1", nil), session{Tenant: tenant, Subject: "analyst"})
	var queue page[map[string]json.RawMessage]
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &queue) != nil || len(queue.Items) != 1 || queue.Next == "" ||
		queue.Items[0]["assessment"] != nil || queue.Items[0]["evidence"] != nil || queue.Items[0]["learning"] == nil {
		t.Fatalf("unexpected lightweight behavior queue: HTTP %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	s.behavior(w, httptest.NewRequest("GET", "/behavior?view=queue&state=alerted&limit=1&after="+queue.Next, nil), session{Tenant: tenant, Subject: "analyst"})
	var second page[behaviorQueueRow]
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &second) != nil || len(second.Items) != 1 || second.Next != "" || second.Items[0].ID == queue.Next {
		t.Fatalf("unexpected next behavior page: HTTP %d %s", w.Code, w.Body)
	}
	req := httptest.NewRequest("GET", "/behavior/"+rows[0].ID, nil)
	req.SetPathValue("id", rows[0].ID)
	w = httptest.NewRecorder()
	s.behaviorDetail(w, req, session{Tenant: tenant, Subject: "analyst"})
	var selected behaviorRow
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &selected) != nil || selected.ID != rows[0].ID ||
		selected.Alert == nil || *selected.Alert != *rows[0].Alert || len(selected.Evidence) != 6 || selected.Assessment.History != 6 {
		t.Fatalf("unexpected assessment detail: HTTP %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	s.behaviorDetail(w, req, session{Tenant: tenant + "b", Subject: "analyst"})
	if w.Code != 404 {
		t.Fatalf("assessment detail crossed workspace boundary: HTTP %d", w.Code)
	}
	req.SetPathValue("id", "invalid")
	w = httptest.NewRecorder()
	s.entityRisk(w, req, session{Tenant: tenant, Subject: "analyst"})
	if w.Code != 400 {
		t.Fatalf("invalid assessment ID returned HTTP %d", w.Code)
	}
}

func TestBehaviorBatchProjection(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := server{db: store{pool}}
	tenant := fmt.Sprintf("batch-%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Hour).Add(30 * time.Minute)
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		// Deliberately supply inconsistent lookup fields. The insert trigger
		// must derive them from the immutable normalized event.
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.events
   (tenant,source,source_event_id,normalized,processed_at,entity_actor,event_ms,signin_outcome)
   SELECT $1,'fixture',i::text,jsonb_build_object('actor','account','class_uid',3002,
    'activity_id',1,'status_id',1,'time',$2::bigint-i),now(),'wrong',0,'2'
   FROM generate_series(1,300) i`, tenant, now.UnixMilli())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{300, 0} {
		if count, err := s.evaluateBehavior(ctx, tenant, now); err != nil || count != want {
			t.Fatalf("processed %d, want %d: %v", count, want, err)
		}
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var matched, assessed int
		err := tx.QueryRow(ctx, `SELECT count(*),(SELECT (assessment->>'observed')::int
   FROM omnitrix.behavior_windows WHERE tenant=$1 AND entity='account')
   FROM omnitrix.events WHERE tenant=$1 AND entity_actor='account' AND signin_outcome='1'
    AND behavior_checked AND event_ms=(normalized->>'time')::bigint`, tenant).Scan(&matched, &assessed)
		if err != nil {
			return err
		}
		if matched != 300 || assessed != 300 {
			return fmt.Errorf("expected 300 events, got %d projected and %d assessed", matched, assessed)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The indexed lookup must still find a success that arrived before its failures.
func TestIndexedLateSignins(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("requires migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store{pool}
	tenant := fmt.Sprintf("late-%d", time.Now().UnixNano())
	for _, success := range []bool{true, false} {
		err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO omnitrix.events(tenant,source,source_event_id,normalized)
    SELECT $1,'identity',i::text,jsonb_build_object('actor','alice','time',1700000000000+i,
     'class_uid',3002,'activity_id',1,'status_id',CASE WHEN i=6 THEN 1 ELSE 2 END)
    FROM generate_series(1,6)i WHERE (i=6)=$2`, tenant, success)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.process(ctx, tenant, nil); err != nil {
			t.Fatal(err)
		}
	}
	err = db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var matches, evidence int
		err := tx.QueryRow(ctx, `SELECT count(DISTINCT a.id),count(DISTINCT se.event_id)
    FROM omnitrix.alerts a JOIN omnitrix.alert_sequence_events se ON (se.tenant,se.alert_id)=(a.tenant,a.id)
    JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id)
    WHERE a.tenant=$1 AND a.rule_id=$2 AND e.source_event_id='6'`, tenant, signinSequenceRuleID).Scan(&matches, &evidence)
		if err != nil {
			return err
		}
		if matches != 1 || evidence != 5 {
			return fmt.Errorf("got %d sequence alerts with %d failures", matches, evidence)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAffectedBehaviorHours(t *testing.T) {
	day := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	obs := []observation{{At: day.Add(2 * time.Hour), Pending: true}, {At: day.Add(time.Hour)}, {At: day.Add(-time.Hour)}}
	oldest := day.Add(-21 * time.Hour)
	if got := affectedBehaviorHours(obs, oldest, false); len(got) != 1 || got[0] != obs[0].At {
		t.Fatal(got)
	}
	obs[2].Pending = true
	if got := affectedBehaviorHours(obs, oldest, false); len(got) != 3 {
		t.Fatal(got)
	}
	obs[2].Pending = false
	if got := affectedBehaviorHours(obs, oldest, true); len(got) != 3 {
		t.Fatal(got)
	}
	obs = append(obs, observation{At: day.Add(-48 * time.Hour), Pending: true})
	if got := affectedBehaviorHours(obs, oldest, false); len(got) != 3 {
		t.Fatal(got)
	}
}
