package main

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const findingQuery = `WITH ranked AS (
 SELECT f.id,f.asset_id,f.reference,f.component,f.title,f.cvss,f.exploited,
 f.owner_name AS owner,f.state,f.due,f.revision,f.updated_at,a.hostname,a.criticality,t.status AS scanner_state,t.observed AS scanner_time,t.external_id AS scanner_asset,
 f.due < (now() AT TIME ZONE 'UTC')::date AND f.state<>'verified' AS overdue,
 round(f.cvss*6)::int + CASE WHEN f.exploited THEN 20 ELSE 0 END +
 CASE a.criticality WHEN 'critical' THEN 20 WHEN 'high' THEN 15 WHEN 'medium' THEN 10 ELSE 5 END AS risk
 FROM omnitrix.findings f JOIN omnitrix.assets a ON (a.tenant,a.id)=(f.tenant,f.asset_id)
 LEFT JOIN omnitrix.tenable_findings t ON (t.tenant,t.finding_id)=(f.tenant,f.id)
 WHERE f.tenant=$1 AND ($2='' OR f.id=nullif($2,'')::uuid)
 ) `

func (s server) findings(w http.ResponseWriter, r *http.Request, p session) {
	id := r.PathValue("id")
	q := r.URL.Query()
	state, search := q.Get("state"), strings.TrimSpace(q.Get("q"))
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit := 25
	if id == "" && q.Has("limit") {
		limit, ok = requestPageSize(w, r)
		if !ok {
			return
		}
	}
	if !utf8.ValidString(search) || len(search) > 200 || strings.ContainsRune(search, 0) || !map[string]bool{"": true, "all": true, "open": true, "working": true, "review": true, "verified": true, "overdue": true}[state] {
		problem(w, 400, "Invalid finding filter.")
		return
	}
	ctx := r.Context()
	var response any
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
			return err
		}
		if id != "" {
			column := `to_jsonb(ranked)||jsonb_build_object('history',coalesce((
 SELECT jsonb_agg(to_jsonb(h)-'tenant'-'finding_id' ORDER BY revision DESC)
 FROM omnitrix.finding_history h WHERE tenant=$1 AND finding_id=ranked.id),'[]'::jsonb))`
			if q.Get("view") == "summary" {
				column = "to_jsonb(ranked)"
			}
			var item json.RawMessage
			err := tx.QueryRow(ctx, findingQuery+"SELECT "+column+" FROM ranked", p.Tenant, id).Scan(&item)
			response = item
			return err
		}
		var result json.RawMessage
		err := tx.QueryRow(ctx, findingQuery+`, matched AS MATERIALIZED (
 SELECT * FROM ranked
 WHERE (CASE $3::text WHEN '' THEN state<>'verified' WHEN 'all' THEN true WHEN 'overdue' THEN overdue ELSE state=$3 END)
 AND ($4='' OR strpos(lower(concat_ws(' ',reference,title,component,hostname,owner)),lower($4))>0)
 ), marker AS (
 SELECT id,state,risk,due FROM matched WHERE id=nullif($5,'')::uuid
 ), batch AS MATERIALIZED (
 SELECT m.* FROM matched m LEFT JOIN marker k ON true WHERE k.id IS NULL OR
  ((m.state='verified'),-m.risk,m.due,m.id)>((k.state='verified'),-k.risk,k.due,k.id)
 ORDER BY (m.state='verified'),-m.risk,m.due,m.id LIMIT ($6::int + 1)
 ), slice AS (
 SELECT * FROM batch ORDER BY (state='verified'),-risk,due,id LIMIT $6::int
 )
 SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY (s.state='verified'),-s.risk,s.due,s.id) FROM slice s),'[]'),
 'unmatched',(SELECT count(*) FROM omnitrix.tenable_assets WHERE tenant=$1 AND asset_id IS NULL),
 'total',count(*),'overdue',count(*) FILTER(WHERE overdue),'urgent',count(*) FILTER(WHERE risk>=80 AND state<>'verified'),
 'next',CASE WHEN (SELECT count(*) FROM batch)>$6 THEN
  (SELECT id FROM slice ORDER BY (state='verified') DESC,risk,due DESC,id DESC LIMIT 1) END)
 FROM matched`, p.Tenant, id, state, search, after, limit).Scan(&result)
		response = result
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, response)
}

type remediation struct {
	Owner    string `json:"owner"`
	State    string `json:"state"`
	Note     string `json:"note"`
	Due      string `json:"due"`
	Revision int    `json:"revision"`
}
type newFinding struct {
	remediation
	Asset     string   `json:"asset_id"`
	Title     string   `json:"title"`
	Component string   `json:"component"`
	Reference string   `json:"reference"`
	CVSS      *float64 `json:"cvss"`
	Exploited bool     `json:"exploited"`
}

func findingTransition(old, next string) bool {
	if old == next {
		return old != "verified"
	}
	switch old {
	case "open":
		return next == "working"
	case "working":
		return next == "review"
	case "review":
		return next == "verified" || next == "working"
	case "verified":
		return next == "open"
	}
	return false
}
func (s server) saveFinding(w http.ResponseWriter, r *http.Request, p session) {
	id := r.PathValue("id")
	create := id == ""
	var f newFinding
	var body any = &f.remediation
	if create {
		body = &f
	}
	if !readJSON(w, r, 16384, body) {
		return
	}
	valid := func(v *string, max int) bool {
		*v = strings.TrimSpace(*v)
		return *v != "" && len(*v) <= max && !strings.ContainsFunc(*v, unicode.IsControl)
	}
	due, err := time.Parse("2006-01-02", f.Due)
	f.Note = strings.TrimSpace(f.Note)
	if err != nil || due.Year() < 1 || !valid(&f.Owner, 160) || f.Note == "" || len(f.Note) > 2000 || strings.ContainsRune(f.Note, 0) {
		problem(w, 400, "Enter an owner, due date and remediation note.")
		return
	}
	if create {
		if !uuidPattern.MatchString(f.Asset) || !valid(&f.Title, 200) || !valid(&f.Reference, 100) || !valid(&f.Component, 160) || f.CVSS == nil || *f.CVSS < 0 || *f.CVSS > 10 || math.Round(*f.CVSS*10) != *f.CVSS*10 || f.Revision != 0 || f.State != "" {
			problem(w, 400, "Check the asset, reference, title, component and CVSS score (0–10, one decimal).")
			return
		}
		f.State = "open"
	}
	conflict := errors.New("stale finding")
	invalid := errors.New("invalid transition")
	scanner := errors.New("scanner verification required")
	ctx := r.Context()
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		action := "finding.created"
		if create {
			err := tx.QueryRow(ctx, `INSERT INTO omnitrix.findings(tenant,asset_id,reference,component,title,cvss,exploited,owner_name,due)
 SELECT tenant,id,$3,$4,$5,$6,$7,$8,$9 FROM omnitrix.assets WHERE tenant=$1 AND id=$2 RETURNING id::text,revision`, p.Tenant, f.Asset, f.Reference, f.Component, f.Title, *f.CVSS, f.Exploited, f.Owner, due).Scan(&id, &f.Revision)
			if err != nil {
				return err
			}
		} else {
			var old string
			var rev int
			if err := tx.QueryRow(ctx, `SELECT state,revision,asset_id::text FROM omnitrix.findings WHERE tenant=$1 AND id=$2 FOR UPDATE`, p.Tenant, id).Scan(&old, &rev, &f.Asset); err != nil {
				return err
			}
			if rev != f.Revision {
				return conflict
			}
			if f.State == "verified" {
				var imported bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.tenable_findings WHERE tenant=$1 AND finding_id=$2)`, p.Tenant, id).Scan(&imported); err != nil {
					return err
				}
				if imported {
					return scanner
				}
			}
			if !findingTransition(old, f.State) {
				return invalid
			}
			action = "finding.updated"
			if old != f.State {
				action = "finding." + f.State
				if old == "verified" {
					action = "finding.reopened"
				}
			}
			f.Revision++
			if _, err := tx.Exec(ctx, `UPDATE omnitrix.findings SET state=$3,owner_name=$4,due=$5,revision=$6,updated_at=now() WHERE tenant=$1 AND id=$2`, p.Tenant, id, f.State, f.Owner, due, f.Revision); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.finding_history(tenant,finding_id,revision,actor,state,owner_name,due,note) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, p.Tenant, id, f.Revision, p.actor(), f.State, f.Owner, due, f.Note); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, action, id, map[string]any{"asset_id": f.Asset, "owner": f.Owner, "state": f.State, "due": f.Due, "revision": f.Revision})
	})
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, scanner):
		problem(w, 409, "A newer fixed observation from Tenable is required.")
	case errors.Is(err, conflict):
		problem(w, 409, "Finding changed. Refresh before saving.")
	case errors.Is(err, invalid):
		problem(w, 400, "Complete the current remediation step first.")
	case errors.As(err, &pg) && pg.Code == "23505":
		problem(w, 409, "This asset and component already have that finding. Open the existing record.")
	case err != nil:
		dbError(w, err)
	default:
		status := 200
		if create {
			status = 201
		}
		reply(w, status, map[string]any{"id": id, "revision": f.Revision})
	}
}
