package main

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// This cap bounds per-request database work independently of tenant volume.
const dashboardRowLimit = 25000
const dashboardRuleLimit = 100

type dashboardBucket struct {
	StartsAt              time.Time `json:"starts_at"`
	Ingested              int       `json:"ingested"`
	Replayed              int       `json:"replayed"`
	Alerts                int       `json:"alerts"`
	Critical              int       `json:"critical"`
	High                  int       `json:"high"`
	Medium                int       `json:"medium"`
	Low                   int       `json:"low"`
	IngestionLagSeconds   *float64  `json:"ingestion_lag_seconds,omitempty"`
	DetectionDelaySeconds *float64  `json:"detection_delay_seconds,omitempty"`
}

type dashboardRuleActivity struct {
	RuleID      string    `json:"rule_id"`
	Version     int       `json:"version"`
	Title       string    `json:"title"`
	Source      string    `json:"source"`
	Alerts      int       `json:"alerts"`
	LastAlertAt time.Time `json:"last_alert_at"`
}

type dashboardMappedRule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Version  int    `json:"version"`
	Severity string `json:"severity"`
	Origin   string `json:"origin"`
	Source   string `json:"source,omitempty"`
}

type dashboardTechnique struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Rules       int                   `json:"rules"`
	ActiveRules []dashboardMappedRule `json:"active_rules"`
}

type dashboardLifecycle struct {
	DetectionSamples      int      `json:"detection_samples"`
	ResolutionSamples     int      `json:"resolution_samples"`
	MeanDetectionSeconds  *float64 `json:"mean_detection_seconds"`
	MeanResolutionSeconds *float64 `json:"mean_resolution_seconds"`
}

type dashboardResult struct {
	Lifecycle           dashboardLifecycle      `json:"lifecycle"`
	Layout              dashboardLayout         `json:"layout"`
	Range               string                  `json:"range"`
	AttackMatrix        *attackMatrix           `json:"attack_matrix,omitempty"`
	AttackCoverage      []dashboardTechnique    `json:"attack_coverage"`
	AttackCatalogSize   int                     `json:"attack_catalog_size"`
	RuleActivity        []dashboardRuleActivity `json:"rule_activity"`
	RuleActivityLimited bool                    `json:"rule_activity_limited"`
	AsOf                time.Time               `json:"as_of"`
	BucketHours         int                     `json:"bucket_hours"`
	SampleLimit         int                     `json:"sample_limit"`
	IngestionLimited    bool                    `json:"ingestion_limited"`
	DetectionLimited    bool                    `json:"detection_limited"`
	Buckets             []dashboardBucket       `json:"buckets"`
}

const dashboardSQL = `WITH bounds AS (
	SELECT statement_timestamp() AS end_at, make_interval(hours=>$2) AS span,
		date_bin(make_interval(hours=>$2),statement_timestamp(),timestamptz '2000-01-01 00:00:00+00') AS current_bucket
), period AS (
	SELECT *, current_bucket-(($3::int-1)*span) AS start_at FROM bounds
), receipts AS MATERIALIZED (
	SELECT e.id,e.received_at,e.was_replayed,(e.normalized->>'time')::bigint AS event_ms FROM omnitrix.events e
	WHERE e.tenant=$1 AND e.received_at>=(SELECT start_at FROM period) AND e.received_at<=(SELECT end_at FROM period)
	ORDER BY e.received_at DESC,e.id DESC LIMIT ($4::int+1)
), detections AS MATERIALIZED (
	SELECT a.id,a.event_id,a.created_at,a.severity,a.rule_id,a.rule_version,a.title FROM omnitrix.alerts a
	WHERE a.tenant=$1 AND a.created_at>=(SELECT start_at FROM period) AND a.created_at<=(SELECT end_at FROM period)
	ORDER BY a.created_at DESC,a.id DESC LIMIT ($4::int+1)
), sampled_detections AS MATERIALIZED (
	SELECT d.*, e.source, e.received_at, e.was_replayed, (e.normalized->>'time')::bigint AS event_ms FROM (SELECT * FROM detections ORDER BY created_at DESC,id DESC LIMIT $4) d
	JOIN omnitrix.events e ON e.tenant=$1 AND e.id=d.event_id
), lifecycle_samples AS (
	SELECT CASE WHEN NOT d.was_replayed AND d.event_ms <= extract(epoch FROM d.created_at)*1000
		THEN extract(epoch FROM d.created_at)::double precision - d.event_ms::double precision/1000 END AS detection_seconds,
		CASE WHEN NOT d.was_replayed AND c.resolved_at >= d.created_at
			THEN extract(epoch FROM c.resolved_at-d.created_at)::double precision END AS resolution_seconds
	FROM sampled_detections d
	LEFT JOIN omnitrix.cases c ON (c.tenant,c.alert_id)=($1,d.id) AND c.status IN ('confirmed','benign')
), lifecycle AS (
	SELECT count(detection_seconds) AS detection_samples, count(resolution_seconds) AS resolution_samples,
		avg(detection_seconds) AS mean_detection_seconds, avg(resolution_seconds) AS mean_resolution_seconds
	FROM lifecycle_samples
), rule_activity AS MATERIALIZED (
	SELECT d.rule_id,d.rule_version AS version,max(d.title) AS title,d.source,count(*) AS alerts,max(d.created_at) AS last_alert_at
	FROM sampled_detections d WHERE $6::boolean GROUP BY d.rule_id,d.rule_version,d.source
	ORDER BY alerts DESC,last_alert_at DESC,d.rule_id,d.rule_version,d.source
	LIMIT ($5::int+1)
), ingest AS (
	SELECT date_bin(w.span,r.received_at,timestamptz '2000-01-01 00:00:00+00') AS bucket,
		count(*) FILTER (WHERE NOT r.was_replayed) AS ingested,count(*) FILTER (WHERE r.was_replayed) AS replayed,
		avg(extract(epoch FROM r.received_at)::double precision-r.event_ms::double precision/1000)
			FILTER (WHERE NOT r.was_replayed) AS lag
	FROM (SELECT * FROM receipts ORDER BY received_at DESC,id DESC LIMIT $4) r,period w GROUP BY 1
), detect AS (
	SELECT date_bin(w.span,d.created_at,timestamptz '2000-01-01 00:00:00+00') AS bucket,count(*) AS alerts,
		count(*) FILTER (WHERE d.severity='critical') AS critical,count(*) FILTER (WHERE d.severity='high') AS high,
		count(*) FILTER (WHERE d.severity='medium') AS medium,count(*) FILTER (WHERE d.severity='low') AS low,
		avg(extract(epoch FROM d.created_at-d.received_at)::double precision) AS delay
	FROM sampled_detections d
	CROSS JOIN period w GROUP BY 1
)
SELECT w.end_at,
	(SELECT count(*)>$4 FROM receipts), (SELECT count(*)>$4 FROM detections), b,
	coalesce(i.ingested,0),coalesce(i.replayed,0),coalesce(d.alerts,0),coalesce(d.critical,0),
	coalesce(d.high,0),coalesce(d.medium,0),coalesce(d.low,0),i.lag,d.delay,
	CASE WHEN b=w.start_at THEN coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.alerts DESC,r.last_alert_at DESC,r.rule_id,r.version,r.source)
		FROM (SELECT * FROM rule_activity ORDER BY alerts DESC,last_alert_at DESC,rule_id,version,source LIMIT $5) r),'[]'::jsonb) END,
	(SELECT count(*)>$5 FROM rule_activity),
	CASE WHEN b=w.start_at THEN (SELECT to_jsonb(lifecycle) FROM lifecycle) END
FROM period w CROSS JOIN LATERAL generate_series(w.start_at,w.current_bucket,w.span) b
LEFT JOIN ingest i ON i.bucket=b LEFT JOIN detect d ON d.bucket=b ORDER BY b`

func (s server) dashboardAttackCatalog(w http.ResponseWriter, _ *http.Request, _ session) {
	reply(w, http.StatusOK, enterpriseAttack)
}

func (s server) dashboard(w http.ResponseWriter, r *http.Request, p session) {
	requestedRange := r.URL.Query().Get("range")
	if requestedRange != "" && requestedRange != "24h" && requestedRange != "7d" {
		problem(w, http.StatusBadRequest, "Choose a 24-hour or 7-day dashboard.")
		return
	}
	result := dashboardResult{SampleLimit: dashboardRowLimit, Buckets: []dashboardBucket{}, AttackCatalogSize: len(attackCatalog)}
	includeDetails := r.URL.Query().Get("view") != "overview"
	if includeDetails {
		result.RuleActivity = []dashboardRuleActivity{}
	}
	if r.URL.Query().Get("catalog") != "omit" {
		result.AttackMatrix = &enterpriseAttack
	}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
			return err
		}
		var err error
		result.Layout, err = readDashboardLayout(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		result.Range = requestedRange
		if result.Range == "" {
			result.Range = result.Layout.DefaultRange
		}
		bucketHours, buckets := 1, 24
		if result.Range == "7d" {
			bucketHours, buckets = 24, 7
		}
		result.BucketHours = bucketHours
		rows, err := tx.Query(ctx, dashboardSQL, p.Tenant, bucketHours, buckets, dashboardRowLimit, dashboardRuleLimit, includeDetails)
		if err != nil {
			return err
		}
		result.Buckets, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (dashboardBucket, error) {
			var b dashboardBucket
			var activity []dashboardRuleActivity
			var lifecycle *dashboardLifecycle
			err := row.Scan(&result.AsOf, &result.IngestionLimited, &result.DetectionLimited, &b.StartsAt, &b.Ingested, &b.Replayed,
				&b.Alerts, &b.Critical, &b.High, &b.Medium, &b.Low, &b.IngestionLagSeconds, &b.DetectionDelaySeconds, &activity, &result.RuleActivityLimited, &lifecycle)
			if lifecycle != nil {
				result.Lifecycle = *lifecycle
			}
			if includeDetails && activity != nil {
				result.RuleActivity = activity
			}
			return b, err
		})
		if err != nil {
			return err
		}
		if !includeDetails {
			return nil
		}
		managed, err := publishedDetections(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		result.AttackCoverage = techniqueCoverage(s.repositoryRules, managed)
		return nil
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func techniqueCoverage(repository, managed []rule) []dashboardTechnique {
	mappings := make(map[string][]dashboardMappedRule)
	for _, rules := range [][]rule{repository, managed} {
		for _, rule := range rules {
			origin := "repository"
			if rule.managed {
				origin = "workspace"
			}
			mapping := dashboardMappedRule{ID: rule.ID, Title: rule.Title, Version: rule.Version,
				Severity: rule.Level, Origin: origin, Source: rule.eventSource}
			for _, id := range rule.AttackTechniques {
				if attackCatalog[id] != "" {
					mappings[id] = append(mappings[id], mapping)
				}
			}
		}
	}
	coverage := make([]dashboardTechnique, 0, len(mappings))
	for id, rules := range mappings {
		coverage = append(coverage, dashboardTechnique{ID: id, Name: attackCatalog[id], Rules: len(rules), ActiveRules: rules})
	}
	slices.SortFunc(coverage, func(a, b dashboardTechnique) int { return strings.Compare(a.ID, b.ID) })
	return coverage
}
