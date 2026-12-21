package main

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	iocRuleID     = "c4e5204e-1373-4dbe-ba10-31163eac0098"
	iocBatchLimit = 500
	iocListLimit  = 100
)

var indicatorLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var indicatorHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func canonicalIOC(kind, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case "ipv4", "ipv6":
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" || (kind == "ipv4" && !addr.Is4()) || (kind == "ipv6" && (!addr.Is6() || addr.Is4In6())) {
			return ""
		}
		return addr.String()
	case "domain":
		value = strings.TrimSuffix(value, ".")
		if len(value) > 253 || !strings.Contains(value, ".") {
			return ""
		}
		if _, err := netip.ParseAddr(value); err == nil {
			return ""
		}
		for _, label := range strings.Split(value, ".") {
			if !indicatorLabel.MatchString(label) {
				return ""
			}
		}
		return value
	case "sha256":
		if indicatorHash.MatchString(value) {
			return value
		}
	}
	return ""
}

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
		value := canonicalIOC(item.Kind, item.Value)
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
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.threat_indicators (tenant,kind,value,feed,confidence,active,expires_at)
			SELECT $1,i.kind,i.value,$2,i.confidence,i.active,i.expires_at
			FROM jsonb_to_recordset($3::jsonb) AS i(kind text,value text,confidence int,active bool,expires_at timestamptz)
			ORDER BY i.kind COLLATE "C",i.value COLLATE "C"
			ON CONFLICT (tenant,kind,value,feed) DO UPDATE SET confidence=excluded.confidence, active=excluded.active,
				expires_at=excluded.expires_at,last_seen=statement_timestamp()`, p.Tenant, input.Feed, items)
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

func (s server) listIndicators(w http.ResponseWriter, r *http.Request, p session) {
	feed := r.URL.Query().Get("feed")
	if feed != "" && !identifier.MatchString(feed) {
		problem(w, http.StatusBadRequest, "Enter a valid feed name.")
		return
	}
	ctx := r.Context()
	var items []indicatorRow
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind,value,feed,confidence,active,expires_at,first_seen,last_seen
			FROM omnitrix.threat_indicators WHERE tenant=$1 AND ($2='' OR feed=$2)
			ORDER BY last_seen DESC,kind,value,feed LIMIT $3`, p.Tenant, feed, iocListLimit+1)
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
	reply(w, http.StatusOK, struct {
		Items   []indicatorRow `json:"items"`
		Limited bool           `json:"limited"`
	}{items[:min(len(items), iocListLimit)], len(items) > iocListLimit})
}

type iocCandidate struct {
	EventID string `json:"event_id"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Field   string `json:"field"`
}

func eventIOCs(items []iocCandidate, id string, event normalizedEvent) []iocCandidate {
	add := func(kind, value, field string) {
		if canonical := canonicalIOC(kind, value); canonical != "" {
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
