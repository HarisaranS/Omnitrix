package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type store struct {
	pool *pgxpool.Pool
}

func (s store) transaction(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	return s.transactionOptions(ctx, tenant, pgx.TxOptions{}, fn)
}

func (s store) transactionOptions(ctx context.Context, tenant string, opts pgx.TxOptions, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT set_config('omnitrix.tenant', $1, true)", tenant)
		// Bind the tenant to this transaction, including transactions sharing a pool connection.
		if err != nil {
			return err
		}
		return fn(tx)
	})
}

func audit(ctx context.Context, tx pgx.Tx, tenant, actor, action, resource string, details any) error {
	_, err := tx.Exec(ctx, `INSERT INTO omnitrix.audit (tenant, actor, action, resource, details)
		VALUES ($1, $2, $3, nullif($4, ''), $5)`, tenant, actor, action, resource, details)
	return err
}

type ingestRecord struct {
	ID    string          `json:"id"`
	Event json.RawMessage `json:"event"`
	Raw   json.RawMessage `json:"raw,omitempty"`
}

type intakeResult struct {
	Index            int    `json:"index"`
	ID               string `json:"id,omitempty"`
	Status           string `json:"status"`
	QuarantineID     string `json:"quarantine_id,omitempty"`
	QuarantineStatus string `json:"quarantine_status,omitempty"`
}

var errBacklog = errors.New("tenant intake backlog is full")

const backlogLimit = 20000

func lockIntake(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, tenant)
	return err
}

func (s store) ingest(ctx context.Context, c collector, records []json.RawMessage) ([]intakeResult, error) {
	result, err := s.ingestOnce(ctx, c, records)
	// Retry only definitive transaction aborts, never an uncertain commit,
	// validation failure, quota or backlog rejection. Rebuild result statuses.
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "55P03" || pg.Code == "40P01") {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
			return s.ingestOnce(ctx, c, records)
		}
	}
	return result, err
}

func (s store) ingestOnce(ctx context.Context, c collector, records []json.RawMessage) ([]intakeResult, error) {
	batch, err := prepareIntake(records, c)
	if err != nil {
		return nil, err
	}
	var results []intakeResult
	err = s.transaction(ctx, c.Tenant, func(tx pgx.Tx) error {
		// Inserts from separate collectors can run concurrently. Replay and
		// policy changes take this same gate exclusively before touching rows.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))", c.Tenant); err != nil {
			return err
		}
		// Two endpoint batches can touch the same devices in opposite
		// orders across events. Keep those writes ordered within a feed.
		if c.DefenderTenant != "" {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 60))", c.Tenant+":"+c.Source); err != nil {
				return err
			}
		}
		var err error
		results, err = batch.persist(ctx, tx, c, false)
		if err != nil {
			return err
		}
		return quarantineFailures(ctx, tx, c, records, results)
	})
	return results, err
}

type preparedIntake struct {
	results   []intakeResult
	ids       []string
	documents []string
	raw       [][]byte
	indices   []int
	first     map[string]int
}

func prepareIntake(records []json.RawMessage, credential collector) (preparedIntake, error) {
	results := make([]intakeResult, len(records))
	ids := make([]string, 0, len(records))
	documents := make([]string, 0, len(records))
	raw := make([][]byte, 0, len(records))
	indices := make([]int, 0, len(records))
	first := make(map[string]int, len(records))
	for i, data := range records {
		result := &results[i]
		result.Index, result.Status = i, "invalid"
		var record ingestRecord
		err := decodeStrict(bytes.NewReader(data), &record)
		if identifier.MatchString(record.ID) {
			result.ID = record.ID
		}
		if !utf8.Valid(data) || err != nil || result.ID == "" || len(record.Raw) > 16<<10 {
			continue
		}
		var event normalizedEvent
		err = decodeStrict(bytes.NewReader(record.Event), &event)
		if event.Endpoint != nil && (credential.DefenderTenant == "" || !strings.EqualFold(credential.DefenderTenant, event.Endpoint.TenantID)) {
			result.Status, result.ID = "tenant_mismatch", ""
			continue
		}
		if (event.M365Tenant != "" || credential.M365Tenant != "") &&
			(credential.M365Tenant == "" || !strings.EqualFold(credential.M365Tenant, event.M365Tenant)) {
			result.Status, result.ID = "tenant_mismatch", ""
			continue
		}
		if event.WorkspaceCustomer != credential.WorkspaceCustomer || event.OktaOrg != credential.OktaOrg {
			result.Status, result.ID = "tenant_mismatch", ""
			continue
		}
		workspace := ""
		if event.Sentinel != nil {
			workspace = event.Sentinel.Workspace
		}
		if event.SentinelAlert != nil {
			workspace = event.SentinelAlert.Workspace
		}
		falconCID := ""
		if event.Falcon != nil {
			falconCID = event.Falcon.CID
		}
		sentinelOneAccount := ""
		if event.SentinelOne != nil {
			sentinelOneAccount = event.SentinelOne.AccountID
		}
		cortexHost := ""
		if event.CortexXDR != nil {
			cortexHost = event.CortexXDR.Host
		}
		visionAccount := ""
		if event.VisionOne != nil {
			visionAccount = event.VisionOne.Account
		}
		qradarAccount := ""
		if event.QRadar != nil {
			qradarAccount = event.QRadar.Account
		}
		cloudSite := ""
		if event.SentinelOneCloud != nil {
			sentinelOneAccount, cloudSite = event.SentinelOneCloud.AccountID, event.SentinelOneCloud.SiteID
		}
		oatCustomer := ""
		if event.VisionOneOAT != nil {
			visionAccount, oatCustomer = event.VisionOneOAT.Account, event.VisionOneOAT.CustomerID
		}
		xsoarHost := ""
		if event.CortexXSOAR != nil {
			xsoarHost = event.CortexXSOAR.Host
		}
		soarAccount := ""
		if event.SplunkSOAR != nil {
			soarAccount = event.SplunkSOAR.Account
		}
		qradarSOARAccount := ""
		if event.QRadarSOAR != nil {
			qradarSOARAccount = event.QRadarSOAR.Account
		}
		sirAccount := ""
		if event.ServiceNowSIR != nil {
			sirAccount = event.ServiceNowSIR.Account
		}
		if sirAccount != credential.ServiceNowSIRAccount || qradarSOARAccount != credential.QRadarSOARAccount || soarAccount != credential.SplunkSOARAccount || xsoarHost != credential.CortexXSOARHost || oatCustomer != credential.VisionOneOATCustomer || cloudSite != credential.SentinelOneCloudSite || workspace != credential.SentinelWorkspace || falconCID != credential.FalconCID ||
			sentinelOneAccount != credential.SentinelOneAccount || cortexHost != credential.CortexXDRHost || visionAccount != credential.VisionOneAccount ||
			qradarAccount != credential.QRadarAccount {
			result.Status, result.ID = "tenant_mismatch", ""
			continue
		}
		if err != nil || !event.valid() || (credential.DefenderTenant != "" && event.Endpoint == nil) {
			continue
		}
		document, err := json.Marshal(event)
		if err != nil {
			return preparedIntake{}, err
		}
		if _, seen := first[record.ID]; !seen {
			first[record.ID] = i
		}
		ids = append(ids, record.ID)
		documents = append(documents, string(document))
		raw = append(raw, []byte(record.Raw))
		indices = append(indices, i)
	}
	return preparedIntake{results: results, ids: ids, documents: documents, raw: raw, indices: indices, first: first}, nil
}

// Serialize only the accounting, pending-limit and quarantine checks.
// Use a separate statement so READ COMMITTED sees the preceding commit.
// Never upgrade the shared gate: two simultaneous upgrades could deadlock.
func lockAccounting(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 59))", tenant)
	return err
}

func (batch preparedIntake) persist(ctx context.Context, tx pgx.Tx, c collector, replay bool) ([]intakeResult, error) {
	results, ids, indices := batch.results, batch.ids, batch.indices
	if len(ids) == 0 {
		return results, lockAccounting(ctx, tx, c.Tenant)
	}
	rows, err := tx.Query(ctx, `INSERT INTO omnitrix.events (tenant, source, source_event_id, normalized, raw, was_replayed)
            SELECT $1, $2, id, doc::jsonb, raw, $6 FROM (
                SELECT DISTINCT ON (id) id, doc, raw FROM unnest($3::text[], $4::text[], $5::bytea[])
                    WITH ORDINALITY AS input(id, doc, raw, ord) ORDER BY id, ord
            ) AS input
            ON CONFLICT (tenant, source, source_event_id) DO NOTHING
            RETURNING source_event_id, octet_length(normalized::text)::bigint + coalesce(octet_length(raw),0)`, c.Tenant, c.Source, ids, batch.documents, batch.raw, replay)
	if err != nil {
		return nil, err
	}
	var count int
	var size int64
	for rows.Next() {
		var id string
		var eventSize int64
		if err := rows.Scan(&id, &eventSize); err != nil {
			rows.Close()
			return nil, err
		}
		results[batch.first[id]].Status = "accepted"
		count++
		size += eventSize
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := lockAccounting(ctx, tx, c.Tenant); err != nil {
		return nil, err
	}
	if count > 0 {
		if err := meterIntake(ctx, tx, c.Tenant, count, size); err != nil {
			return nil, err
		}
	}

	if count != len(ids) {
		rows, err := tx.Query(ctx, `SELECT e.normalized = input.doc::jsonb AND e.raw IS NOT DISTINCT FROM input.raw
                FROM unnest($3::text[], $4::text[], $5::bytea[]) WITH ORDINALITY AS input(id, doc, raw, ord)
                JOIN omnitrix.events e ON e.tenant = $1 AND e.source = $2 AND e.source_event_id = input.id
                ORDER BY input.ord`, c.Tenant, c.Source, ids, batch.documents, batch.raw)
		if err != nil {
			return nil, err
		}
		matches, err := pgx.CollectRows(rows, pgx.RowTo[bool])
		if err != nil {
			return nil, err
		}
		if len(matches) != len(indices) {
			return nil, errors.New("intake reconciliation did not return every record")
		}
		for n, match := range matches {
			result := &results[indices[n]]
			if result.Status == "accepted" {
				continue
			}
			result.Status = "conflict"
			if match {
				result.Status = "duplicate"
			}
		}
	}
	if count == 0 {
		return results, nil
	}
	var pending int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id FROM omnitrix.events
            WHERE tenant = $1 AND processed_at IS NULL LIMIT $2) AS pending`, c.Tenant, backlogLimit+1).Scan(&pending)
	if err != nil {
		return nil, err
	}
	if pending > backlogLimit {
		return nil, errBacklog
	}
	return results, audit(ctx, tx, c.Tenant, "collector:"+c.Source, "events.accepted", c.Source, map[string]int{"accepted": count})
}

func providerFinding(event normalizedEvent) (scope, id, severity string) {
	if item := event.Endpoint; item != nil {
		return item.TenantID, item.AlertID, item.Severity
	}
	if item := event.Sentinel; item != nil {
		return item.Workspace, item.ID, item.AlertSeverity()
	}
	if item := event.Falcon; item != nil {
		return item.CID, item.ID, item.AlertSeverity()
	}
	if item := event.SentinelOne; item != nil {
		return item.AccountID, item.ID, item.AlertSeverity()
	}
	if item := event.CortexXDR; item != nil {
		return item.Host, strconv.FormatInt(item.ID, 10), item.AlertSeverity()
	}
	if item := event.VisionOne; item != nil {
		return item.Account, item.ID, item.AlertSeverity()
	}
	if item := event.QRadar; item != nil {
		return item.Account, strconv.FormatInt(item.ID, 10), item.AlertSeverity()
	}
	if item := event.SentinelAlert; item != nil {
		return item.Workspace, item.ID, item.AlertSeverity()
	}
	if item := event.SentinelOneCloud; item != nil {
		return item.AccountID + ":" + item.SiteID, item.ID, item.AlertSeverity()
	}
	if item := event.VisionOneOAT; item != nil {
		return item.Account + ":" + item.CustomerID, item.ID, item.AlertSeverity()
	}
	if item := event.CortexXSOAR; item != nil {
		return item.Host, item.ID, item.AlertSeverity()
	}
	if item := event.SplunkSOAR; item != nil {
		return item.Account, strconv.FormatInt(item.ID, 10), item.AlertSeverity()
	}
	if item := event.QRadarSOAR; item != nil {
		return item.Account, strconv.FormatInt(item.ID, 10), item.AlertSeverity()
	}
	if item := event.ServiceNowSIR; item != nil {
		return item.Account, item.ID, item.AlertSeverity()
	}
	return "", "", ""
}

func (s store) process(ctx context.Context, tenant string, rules []rule) (int, error) {
	return s.processWithAliases(ctx, tenant, rules, nil)
}

func (s store) processWithAliases(ctx context.Context, tenant string, rules []rule, configured entityIndex) (int, error) {
	var processed int
	err := s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		// Workers update processed_at only. This lock permits foreign-key checks
		// when another worker links a pending event as sequence evidence.
		rows, err := tx.Query(ctx, `SELECT id::text, source, normalized FROM omnitrix.events
			WHERE tenant = $1 AND processed_at IS NULL ORDER BY received_at, id LIMIT 128 FOR NO KEY UPDATE SKIP LOCKED`, tenant)
		if err != nil {
			return err
		}
		type pendingEvent struct {
			id, source string
			event      normalizedEvent
		}
		var events []pendingEvent
		for rows.Next() {
			var event pendingEvent
			if err := rows.Scan(&event.id, &event.source, &event.event); err != nil {
				rows.Close()
				return err
			}
			events = append(events, event)
		}
		if err := rows.Err(); err != nil || len(events) == 0 {
			return err
		}
		managed, err := publishedDetections(ctx, tx, tenant)
		if err != nil {
			return err
		}
		entities := configured
		if slices.ContainsFunc(managed, func(r rule) bool { return r.sequence != nil && r.sequence.usesAliases() }) {
			entities, err = readEntityIndex(ctx, tx, tenant, configured)
			if err != nil {
				return err
			}
		}
		// Acquire suppression keys in the same order across workers. Preserve arrival order within a key.
		if slices.ContainsFunc(managed, func(r rule) bool { return r.suppressionMinutes > 0 }) {
			slices.SortStableFunc(events, func(a, b pendingEvent) int {
				if order := cmp.Compare(a.source, b.source); order != 0 {
					return order
				}
				return cmp.Compare(a.event.Actor, b.event.Actor)
			})
		}
		// Workers acquire provider finding keys in a consistent order.
		if slices.ContainsFunc(events, func(e pendingEvent) bool {
			scope, _, _ := providerFinding(e.event)
			return scope != ""
		}) {
			slices.SortStableFunc(events, func(a, b pendingEvent) int {
				left, leftID, _ := providerFinding(a.event)
				right, rightID, _ := providerFinding(b.event)
				if left == "" || right == "" {
					return cmp.Compare(left, right)
				}
				return cmp.Or(cmp.Compare(a.source, b.source), cmp.Compare(left, right), cmp.Compare(leftID, rightID))
			})
		}
		batch := &pgx.Batch{}
		active := slices.Concat(rules, managed)
		for _, rule := range active {
			if rule.sequence == nil {
				continue
			}
			var aliases []sequenceAlias
			groups := make(map[string]bool)
			var changed []string
			for _, event := range events {
				if slices.ContainsFunc(rule.sequence.Steps, func(step sequenceStep) bool {
					return step.matches(event.source, event.event)
				}) && rule.sequence.collectLiveAliases(event.source, event.event, entities, groups, &aliases) {
					changed = append(changed, event.id)
				}
			}
			if len(changed) > 0 {
				query, args := rule.sequenceBatch(tenant, changed, aliases)
				batch.Queue(query, args...)
			}
		}
		ids := make([]string, 0, len(events))
		var alertEvents, alertRules, alertTitles, alertSeverities []string
		var alertVersions []int32
		var candidates []iocCandidate
		var signins []string
		for _, event := range events {
			ids = append(ids, event.id)
			candidates = eventIOCs(candidates, event.id, event.event)
			if event.event.ClassUID == 3002 && event.event.ActivityID != nil && *event.event.ActivityID == 1 &&
				event.event.StatusID != nil && (*event.event.StatusID == 1 || *event.event.StatusID == 2) && strings.TrimSpace(event.event.Actor) != "" {
				signins = append(signins, event.id)
			}
			for _, rule := range active {
				if rule.sequence != nil || (rule.eventSource != "" && rule.eventSource != event.source) || !rule.matches(event.event) {
					continue
				}
				if rule.Source.Category == "endpoint_alert" || rule.Source.Category == "sentinel_incident" || rule.Source.Category == "sentinel_alert" || rule.Source.Category == "falcon_alert" || rule.Source.Category == "sentinelone_threat" || rule.Source.Category == "sentinelone_cloud_alert" || rule.Source.Category == "cortex_xdr_issue" || rule.Source.Category == "cortex_xsoar_incident" || rule.Source.Category == "splunk_soar_container" || rule.Source.Category == "qradar_soar_incident" || rule.Source.Category == "servicenow_sir_incident" || rule.Source.Category == "vision_one_alert" || rule.Source.Category == "vision_one_oat" || rule.Source.Category == "qradar_offense" {
					scope, findingID, severity := providerFinding(event.event)
					batch.Queue(`INSERT INTO omnitrix.alerts
						(tenant,event_id,rule_id,rule_version,title,severity,provider_source,provider_tenant,provider_finding_id)
						VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`,
						tenant, event.id, rule.ID, rule.Version, rule.Title, severity, event.source, scope, findingID)
					continue
				}
				if rule.suppressionMinutes > 0 && strings.TrimSpace(event.event.Actor) != "" {
					batch.Queue(`INSERT INTO omnitrix.alerts
						(tenant,event_id,rule_id,rule_version,title,severity,suppression_source,suppression_actor,suppression_bucket)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8,floor(extract(epoch FROM transaction_timestamp()) / ($9::int * 60))::bigint)
						ON CONFLICT DO NOTHING`,
						tenant, event.id, rule.ID, rule.Version, rule.Title, rule.Level, event.source, event.event.Actor, rule.suppressionMinutes)
					continue
				}
				alertEvents = append(alertEvents, event.id)
				alertRules = append(alertRules, rule.ID)
				alertVersions = append(alertVersions, int32(rule.Version))
				alertTitles = append(alertTitles, rule.Title)
				alertSeverities = append(alertSeverities, rule.Level)
			}
		}
		if len(alertEvents) != 0 {
			batch.Queue(`INSERT INTO omnitrix.alerts (tenant, event_id, rule_id, rule_version, title, severity)
				SELECT $1, event_id::uuid, rule_id::uuid, version, title, severity
				FROM unnest($2::text[], $3::text[], $4::int[], $5::text[], $6::text[])
					AS alerts(event_id, rule_id, version, title, severity)
				ON CONFLICT (tenant, event_id, rule_id, rule_version) DO NOTHING`,
				tenant, alertEvents, alertRules, alertVersions, alertTitles, alertSeverities)
		}
		if len(candidates) != 0 {
			batch.Queue(matchIndicatorsSQL, tenant, candidates, iocRuleID)
		}
		if len(signins) != 0 {
			batch.Queue(signinSequenceSQL, tenant, signins, signinSequenceRuleID)
		}
		batch.Queue(`UPDATE omnitrix.events SET processed_at = clock_timestamp()
			WHERE tenant = $1 AND id = ANY($2::uuid[])`, tenant, ids)
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		processed = len(events)
		return nil
	})
	return processed, err
}

type alertRow struct {
	Priority    *triagePriority   `json:"triage_priority,omitempty"`
	LinkedCase  *linkedCaseTriage `json:"linked_case,omitempty"`
	GroupKey    string            `json:"group_key,omitempty"`
	GroupActor  string            `json:"group_actor,omitempty"`
	GroupSource string            `json:"group_source,omitempty"`
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Severity    string            `json:"severity"`
	CaseID      *string           `json:"case_id,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	RuleID      string            `json:"rule_id"`
	RuleVersion int               `json:"rule_version"`
}

type alertDetail struct {
	Behavior       bool            `json:"behavior,omitempty"`
	SigninSequence bool            `json:"signin_sequence,omitempty"`
	SequenceEvents []sequenceEvent `json:"sequence_events,omitempty"`
	IOCMatches     []iocMatch      `json:"ioc_matches,omitempty"`
	alertRow
	EventID    string          `json:"event_id"`
	Source     string          `json:"source"`
	SourceID   string          `json:"source_event_id"`
	ReceivedAt time.Time       `json:"received_at"`
	Event      normalizedEvent `json:"event"`
	Raw        string          `json:"raw,omitempty"`
}

type caseRow struct {
	Priority            triagePriority `json:"triage_priority"`
	ID                  string         `json:"id"`
	AlertID             string         `json:"alert_id"`
	Title               string         `json:"title"`
	Severity            string         `json:"severity"`
	Status              string         `json:"status"`
	Note                string         `json:"note"`
	Revision            int            `json:"revision"`
	AssignedTo          *string        `json:"assigned_to,omitempty"`
	SLADeadline         *time.Time     `json:"sla_deadline,omitempty"`
	SLAEscalatedAt      *time.Time     `json:"sla_escalated_at,omitempty"`
	SLAStatus           string         `json:"sla_status"`
	DispositionHeld     bool           `json:"disposition_held"`
	HasEndpointEvidence bool           `json:"has_endpoint_evidence,omitempty"`
	PriorityReview      bool           `json:"priority_review"`
	HandoffReview       bool           `json:"handoff_review,omitempty"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

func scanCase(row pgx.Row) (caseRow, error) {
	return scanCaseAt(row, time.Now())
}

func scanCaseAt(row pgx.Row, now time.Time) (caseRow, error) {
	var item caseRow
	err := row.Scan(&item.ID, &item.AlertID, &item.Title, &item.Severity, &item.Status, &item.Note, &item.Revision, &item.UpdatedAt, &item.DispositionHeld, &item.PriorityReview, &item.AssignedTo, &item.SLADeadline, &item.SLAEscalatedAt, &item.SLAStatus, &item.HasEndpointEvidence, &item.HandoffReview)
	item.Priority = scoreTriage(item.Severity, &linkedCaseTriage{
		Status: item.Status, Deadline: item.SLADeadline, Priority: item.PriorityReview,
	}, now)

	return item, err
}
