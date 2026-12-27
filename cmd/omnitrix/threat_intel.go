package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/threatintel"
	"github.com/jackc/pgx/v5"
)

const (
	iocRuleID     = "c4e5204e-1373-4dbe-ba10-31163eac0098"
	iocBatchLimit = 500
	iocListLimit  = 100
)

type indicatorInput struct {
	Kind       string     `json:"kind"`
	Value      string     `json:"value"`
	Confidence *int       `json:"confidence"`
	Active     *bool      `json:"active"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

type indicatorRow struct {
	Kind       string    `json:"kind"`
	Value      string    `json:"value"`
	Feed       string    `json:"feed"`
	Confidence int       `json:"confidence"`
	Active     bool      `json:"active"`
	ExpiresAt  time.Time `json:"expires_at"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

const upsertIndicatorsSQL = `INSERT INTO omnitrix.threat_indicators (tenant,kind,value,feed,confidence,active,expires_at)
			SELECT $1,i.kind,i.value,$2,i.confidence,i.active,i.expires_at
			FROM jsonb_to_recordset($3::jsonb) AS i(kind text,value text,confidence int,active bool,expires_at timestamptz)
			ORDER BY i.kind COLLATE "C",i.value COLLATE "C"
			ON CONFLICT (tenant,kind,value,feed) DO UPDATE SET confidence=excluded.confidence, active=excluded.active,
				expires_at=excluded.expires_at,last_seen=statement_timestamp()`

func (s server) importIndicators(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Feed       string           `json:"feed"`
		Indicators []indicatorInput `json:"indicators"`
	}
	if !readJSON(w, r, 512<<10, &input) {
		return
	}
	if !identifier.MatchString(input.Feed) || len(input.Indicators) == 0 || len(input.Indicators) > iocBatchLimit {
		problem(w, http.StatusBadRequest, "Enter a feed name and between 1 and 500 indicators.")
		return
	}
	now := time.Now().UTC()
	items := make([]indicatorRow, 0, len(input.Indicators))
	seen := make(map[[2]string]bool, len(input.Indicators))
	var withdrawn int
	for i, item := range input.Indicators {
		value := threatintel.Canonical(item.Kind, item.Value)
		key := [2]string{item.Kind, value}
		if value == "" || seen[key] || (item.Confidence != nil && (*item.Confidence < 0 || *item.Confidence > 100)) {
			problem(w, http.StatusBadRequest, fmt.Sprintf("Indicator %d has an invalid value, confidence, or duplicate key.", i+1))
			return
		}
		row := indicatorRow{Kind: item.Kind, Value: value, Confidence: 50, Active: true, ExpiresAt: now.AddDate(0, 0, 30)}
		if item.Confidence != nil {
			row.Confidence = *item.Confidence
		}
		if item.Active != nil {
			row.Active = *item.Active
		}
		if item.ExpiresAt != nil {
			row.ExpiresAt = item.ExpiresAt.UTC()
			if row.ExpiresAt.Year() < 1 || row.ExpiresAt.After(now.AddDate(1, 0, 0)) {
				problem(w, http.StatusBadRequest, fmt.Sprintf("Indicator %d has an expiry outside the supported range.", i+1))
				return
			}
		}
		if !row.Active {
			withdrawn++
		}
		seen[key] = true
		items = append(items, row)
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, upsertIndicatorsSQL, p.Tenant, input.Feed, items)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "threat_intel.imported", input.Feed, map[string]int{"indicators": len(items), "withdrawn": withdrawn})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]int{"imported": len(items), "withdrawn": withdrawn})
}

type indicatorCursor struct {
	Seen              time.Time
	Kind, Value, Feed string
}

func validIndicatorFeed(feed string) bool {
	return len(feed) <= 128 && identifier.MatchString(strings.TrimPrefix(feed, threatintel.MISPFeedPrefix))
}

func validIndicatorKind(kind string) bool {
	return kind == "domain" || kind == "ipv4" || kind == "ipv6" || kind == "sha256"
}

func (s server) listIndicators(w http.ResponseWriter, r *http.Request, p session) {
	q := r.URL.Query()
	feed, kind, state, term := q.Get("feed"), q.Get("kind"), q.Get("state"), strings.TrimSpace(q.Get("q"))
	if feed != "" && !validIndicatorFeed(feed) {
		problem(w, http.StatusBadRequest, "Enter a valid feed name.")
		return
	}
	if (kind != "" && !validIndicatorKind(kind)) ||
		(state != "" && state != "active" && state != "expired" && state != "withdrawn") ||
		len(term) > 253 || !utf8.ValidString(term) || strings.ContainsRune(term, 0) {
		problem(w, http.StatusBadRequest, "Invalid indicator filters.")
		return
	}
	limit := iocListLimit
	if q.Has("limit") {
		var ok bool
		limit, ok = requestPageSize(w, r)
		if !ok {
			return
		}
	}
	var cursor indicatorCursor
	var seen any
	if token := q.Get("after"); token != "" {
		if len(token) > 1024 {
			problem(w, http.StatusBadRequest, "Invalid indicator cursor.")
			return
		}
		value, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || json.Unmarshal(value, &cursor) != nil || cursor.Seen.IsZero() ||
			!validIndicatorFeed(cursor.Feed) || cursor.Value == "" || threatintel.Canonical(cursor.Kind, cursor.Value) != cursor.Value {
			problem(w, http.StatusBadRequest, "Invalid indicator cursor.")
			return
		}
		seen = cursor.Seen
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var items []indicatorRow
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind,value,feed,confidence,active,expires_at,first_seen,last_seen
			FROM omnitrix.threat_indicators WHERE tenant=$1 AND ($2='' OR feed=$2)
			AND ($4='' OR kind=$4) AND ($5='' OR strpos(value,lower($5))>0)
			AND ($6='' OR ($6='active' AND active AND expires_at>statement_timestamp())
			 OR ($6='expired' AND active AND expires_at<=statement_timestamp()) OR ($6='withdrawn' AND NOT active))
			AND ($7::timestamptz IS NULL OR (last_seen <= $7 AND
			 (last_seen < $7 OR (kind,value,feed)>($8::text,$9::text,$10::text))))
			ORDER BY last_seen DESC,kind,value,feed LIMIT $3`, p.Tenant, feed, limit+1, kind, term, state,
			seen, cursor.Kind, cursor.Value, cursor.Feed)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (indicatorRow, error) {
			var item indicatorRow
			err := row.Scan(&item.Kind, &item.Value, &item.Feed, &item.Confidence, &item.Active,
				&item.ExpiresAt, &item.FirstSeen, &item.LastSeen)
			return item, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	result := struct {
		page[indicatorRow]
		Limited bool `json:"limited"`
	}{page: page[indicatorRow]{Items: items[:min(len(items), limit)]}, Limited: len(items) > limit}
	if result.Limited {
		last := result.Items[len(result.Items)-1]
		raw, err := json.Marshal(indicatorCursor{last.LastSeen, last.Kind, last.Value, last.Feed})
		if err != nil {
			dbError(w, err)
			return
		}
		result.Next = base64.RawURLEncoding.EncodeToString(raw)
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}

type indicatorEvidence struct {
	EventID  string    `json:"event_id"`
	SourceID string    `json:"source_event_id"`
	Source   string    `json:"source"`
	Matched  time.Time `json:"matched_at"`
	Fields   []string  `json:"fields"`
	Alert    *string   `json:"alert_id,omitempty"`
	Case     *string   `json:"case_id,omitempty"`
}

func (s server) indicatorMatches(w http.ResponseWriter, r *http.Request, p session) {
	q := r.URL.Query()
	kind, value, feed := q.Get("kind"), q.Get("value"), q.Get("feed")
	if len(value) > 253 || value == "" || threatintel.Canonical(kind, value) != value || !validIndicatorFeed(feed) {
		problem(w, http.StatusBadRequest, "Enter a valid indicator and feed.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	const limit = 20
	items := []indicatorEvidence{}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH recent AS MATERIALIZED (
 SELECT tenant,event_id,matched_at,fields FROM omnitrix.event_ioc_matches
 WHERE tenant=$1 AND kind=$2 AND value=$3 AND feed=$4 ORDER BY matched_at DESC,event_id DESC LIMIT $5
 )
 SELECT m.event_id::text,e.source_event_id,e.source,m.matched_at,m.fields,a.id::text,
 CASE WHEN $8 THEN coalesce(c.id,a.triage_case_id)::text END
 FROM recent m JOIN omnitrix.events e ON (e.tenant,e.id)=(m.tenant,m.event_id)
 LEFT JOIN omnitrix.alerts a ON $6 AND (a.tenant,a.event_id)=(m.tenant,m.event_id) AND a.rule_id=$7 AND a.rule_version=1
 LEFT JOIN omnitrix.cases c ON $8 AND (c.tenant,c.alert_id)=(a.tenant,a.id)
 ORDER BY m.matched_at DESC,m.event_id DESC`, p.Tenant, kind, value, feed, limit+1, p.permits(alertsRead), iocRuleID, p.permits(casesRead))
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[indicatorEvidence])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, struct {
		Items   []indicatorEvidence `json:"items"`
		Limited bool                `json:"limited"`
	}{items[:min(len(items), limit)], len(items) > limit})
}

type iocCandidate struct {
	EventID string `json:"event_id"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Field   string `json:"field"`
}

func eventIOCs(items []iocCandidate, id string, event normalizedEvent) []iocCandidate {
	add := func(kind, value, field string) {
		if canonical := threatintel.Canonical(kind, value); canonical != "" {
			items = append(items, iocCandidate{EventID: id, Kind: kind, Value: canonical, Field: field})
		}
	}
	addIP := func(value, field string) {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return
		}
		addr = addr.Unmap()
		if addr.Is4() {
			add("ipv4", addr.String(), field)
		} else {
			add("ipv6", addr.String(), field)
		}
	}
	if event.DNS != nil {
		add("domain", event.DNS.Query, "dns.query")
		addIP(event.DNS.ClientIP, "dns.client_ip")
	}
	if event.Firewall != nil {
		addIP(event.Firewall.SourceIP, "firewall.src_ip")
		addIP(event.Firewall.DestinationIP, "firewall.dst_ip")
	}
	if event.Endpoint != nil {
		for _, file := range event.Endpoint.Files {
			add("sha256", file.SHA256, "endpoint.files.sha256")
		}
	}
	return items
}

// Both the match snapshots and the generated alerts commit with the detection batch.
const matchIndicatorsSQL = `WITH candidates AS (
	SELECT event_id,kind,value,array_agg(DISTINCT field ORDER BY field) AS fields
	FROM jsonb_to_recordset($2::jsonb) AS i(event_id uuid,kind text,value text,field text)
	GROUP BY event_id,kind,value
), matched AS (
	INSERT INTO omnitrix.event_ioc_matches (tenant,event_id,kind,value,feed,confidence,fields)
	SELECT $1,x.event_id,x.kind,x.value,i.feed,i.confidence,x.fields
	FROM candidates x JOIN LATERAL (
		SELECT feed,confidence FROM omnitrix.threat_indicators
		WHERE tenant=$1 AND kind=x.kind COLLATE "C" AND value=x.value COLLATE "C" AND active AND expires_at>statement_timestamp()
		ORDER BY confidence DESC,feed LIMIT 8
	) i ON true
	ON CONFLICT (tenant,event_id,kind,value,feed) DO NOTHING
	RETURNING event_id,confidence
)
INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity)
SELECT $1,event_id,$3,1,'Threat intelligence match',
	CASE WHEN max(confidence)>=90 THEN 'high' WHEN max(confidence)>=70 THEN 'medium' ELSE 'low' END
FROM matched GROUP BY event_id ON CONFLICT (tenant,event_id,rule_id,rule_version) DO NOTHING`

type iocMatch struct {
	EventID    string    `json:"event_id"`
	Kind       string    `json:"kind"`
	Value      string    `json:"value"`
	Feed       string    `json:"feed"`
	Confidence int       `json:"confidence"`
	Fields     []string  `json:"fields"`
	MatchedAt  time.Time `json:"matched_at"`
}

func readIOCMatches(ctx context.Context, tx pgx.Tx, tenant string, events []string, limit int) ([]iocMatch, error) {
	rows, err := tx.Query(ctx, `SELECT m.event_id::text,m.kind,m.value,m.feed,m.confidence,m.fields,m.matched_at
		FROM unnest($2::uuid[]) WITH ORDINALITY AS input(id,position)
		JOIN omnitrix.event_ioc_matches m ON m.tenant=$1 AND m.event_id=input.id
		ORDER BY input.position,m.kind,m.value,m.feed LIMIT $3`, tenant, events, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (iocMatch, error) {
		var match iocMatch
		err := row.Scan(&match.EventID, &match.Kind, &match.Value, &match.Feed, &match.Confidence, &match.Fields, &match.MatchedAt)
		return match, err
	})
}
