package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

const (
	detectionLimit       = 64
	detectionHistorySize = 20
	dryRunLimit          = 10000
)

var errDetectionConflict = errors.New("detection state conflict")

type detectionDefinition struct {
	Sequence           *managedSequence `json:"sequence,omitempty"`
	Title              string           `json:"title"`
	Severity           string           `json:"severity"`
	ClassUID           int              `json:"class_uid"`
	ActivityID         *int             `json:"activity_id,omitempty"`
	StatusID           *int             `json:"status_id,omitempty"`
	Source             string           `json:"source,omitempty"`
	SuppressionMinutes int              `json:"suppression_minutes"`
	AttackTechniques   []string         `json:"attack_techniques,omitempty"`
	Enabled            bool             `json:"enabled"`
}

func (d detectionDefinition) valid() bool {
	if strings.TrimSpace(d.Title) == "" || len(d.Title) > 200 || strings.ContainsFunc(d.Title, unicode.IsControl) ||
		(d.Sequence == nil && d.ClassUID != 3002 && d.ClassUID != 6003) ||
		(d.Source != "" && !identifier.MatchString(d.Source)) ||
		d.SuppressionMinutes < 0 || d.SuppressionMinutes > 1440 {
		return false
	}
	if d.Sequence != nil && (!d.Sequence.valid() || d.ClassUID != 0 || d.ActivityID != nil || d.StatusID != nil || d.Source != "") {
		return false
	}
	for _, value := range []*int{d.ActivityID, d.StatusID} {
		if value != nil && (*value < 0 || *value > 2147483647) {
			return false
		}
	}
	switch d.Severity {
	case "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

func (d detectionDefinition) compile(id string, version int) rule {
	compiled := rule{ID: id, Version: version, Title: d.Title, Level: d.Severity,
		AttackTechniques: d.AttackTechniques, managed: true, sequence: d.Sequence, eventSource: d.Source, suppressionMinutes: d.SuppressionMinutes}
	class := selectionValue(d.ClassUID)
	compiled.Detection.Selection = map[string]*selectionValue{"class_uid": &class}
	if d.ActivityID != nil {
		value := selectionValue(*d.ActivityID)
		compiled.Detection.Selection["activity_id"] = &value
	}
	if d.StatusID != nil {
		value := selectionValue(*d.StatusID)
		compiled.Detection.Selection["status_id"] = &value
	}
	return compiled
}

type detectionVersion struct {
	ID         string              `json:"id"`
	Version    int                 `json:"version"`
	Definition detectionDefinition `json:"definition"`
	State      string              `json:"state"`
	Author     string              `json:"author"`
	CreatedAt  time.Time           `json:"created_at"`
	TestedAt   *time.Time          `json:"tested_at,omitempty"`
	LastDryRun *dryRunResult       `json:"last_dry_run,omitempty"`
	Reviewer   *string             `json:"reviewer,omitempty"`
	DecidedAt  *time.Time          `json:"decided_at,omitempty"`
}

const detectionFields = "rule_id::text, version, definition, state, author, created_at, tested_at, last_dry_run, reviewer, decided_at"
const detectionSummaryFields = "rule_id::text, version, definition, state, author, created_at, tested_at, NULL::jsonb, reviewer, decided_at"

func scanDetection(row pgx.Row, extra ...any) (detectionVersion, error) {
	var v detectionVersion
	targets := []any{&v.ID, &v.Version, &v.Definition, &v.State, &v.Author, &v.CreatedAt, &v.TestedAt, &v.LastDryRun, &v.Reviewer, &v.DecidedAt}
	err := row.Scan(append(targets, extra...)...)
	return v, err
}

func detectionError(w http.ResponseWriter, err error) {
	if errors.Is(err, errDetectionConflict) {
		problem(w, http.StatusConflict, "This change conflicts with the current rule state or approval policy. Refresh the rule and check its version and reviewer.")
		return
	}
	dbError(w, err)
}

func (s server) detectionCatalog(w http.ResponseWriter, r *http.Request, p session) {
	if r.URL.Query().Get("catalog") == "attack" {
		reply(w, http.StatusOK, enterpriseAttack)
		return
	}
	s.listDetections(w, r, p, true)
}

func (s server) detectionHistory(w http.ResponseWriter, r *http.Request, p session) {
	s.listDetections(w, r, p, false)
}

func (s server) listDetections(w http.ResponseWriter, r *http.Request, p session, catalog bool) {
	type deployment struct {
		Version int  `json:"version"`
		Enabled bool `json:"enabled"`
	}
	result := struct {
		Published map[string]deployment `json:"published,omitempty"`
		Items     []detectionVersion    `json:"items"`
		Next      int                   `json:"next,omitempty"`
	}{Items: []detectionVersion{}}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := r.PathValue("id")
	if !catalog && !uuidPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "Rule not found.")
		return
	}
	fields := detectionFields
	if !p.permits(eventsRead) || (catalog && r.URL.Query().Get("view") == "summary") {
		fields = detectionSummaryFields
	}
	var before int
	if raw := r.URL.Query().Get("before"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || parsed < 1 {
			problem(w, http.StatusBadRequest, "Invalid version cursor.")
			return
		}
		before = int(parsed)
	}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var rows pgx.Rows
		var err error
		if catalog {
			result.Published = make(map[string]deployment)
			rows, err = tx.Query(ctx, `SELECT `+fields+`, deployed_version, deployed_enabled
				FROM (SELECT latest.*, deployed.version deployed_version, (deployed.definition->>'enabled')::boolean deployed_enabled FROM omnitrix.detection_versions AS roots CROSS JOIN LATERAL (
					SELECT * FROM omnitrix.detection_versions history
					WHERE history.tenant=$1 AND history.rule_id=roots.rule_id
					ORDER BY history.version DESC LIMIT 1
				) AS latest
 LEFT JOIN omnitrix.detection_versions deployed ON deployed.tenant=roots.tenant AND deployed.rule_id=roots.rule_id AND deployed.state='published'
				WHERE roots.tenant=$1 AND roots.version=1) AS catalog ORDER BY rule_id`, p.Tenant)
		} else {
			rows, err = tx.Query(ctx, `SELECT `+fields+` FROM omnitrix.detection_versions
				WHERE tenant=$1 AND rule_id=$2 AND ($3=0 OR version<$3)
				ORDER BY version DESC LIMIT $4`, p.Tenant, id, before, detectionHistorySize+1)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var version *int
			var enabled *bool
			var extra []any
			if catalog {
				extra = []any{&version, &enabled}
			}
			v, err := scanDetection(rows, extra...)
			if err != nil {
				return err
			}
			if version != nil && enabled != nil {
				result.Published[v.ID] = deployment{*version, *enabled}
			}
			result.Items = append(result.Items, v)
		}
		return rows.Err()
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if !catalog && len(result.Items) > detectionHistorySize {
		result.Items = result.Items[:detectionHistorySize]
		result.Next = result.Items[detectionHistorySize-1].Version
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}

func lockDetectionWrites(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 10))", tenant)
	return err
}

func (s server) createDetection(w http.ResponseWriter, r *http.Request, p session) {
	var input detectionDefinition
	if !readJSON(w, r, 4096, &input) {
		return
	}
	if !validAttackTechniques(input.AttackTechniques) {
		problem(w, http.StatusBadRequest, "Choose up to 16 unique Enterprise ATT&CK technique IDs from catalog v20.1.")
		return
	}
	if !input.valid() {
		problem(w, http.StatusBadRequest, "Invalid rule definition. Sequences require 2–5 steps, a 1–1,440 minute window, and a final count of 1.")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	if id != "" && !uuidPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "Rule not found.")
		return
	}
	var created detectionVersion
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockDetectionWrites(ctx, tx, p.Tenant); err != nil {
			return err
		}
		version := 1
		if id == "" {
			var count int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM omnitrix.detection_versions WHERE tenant=$1 AND version=1", p.Tenant).Scan(&count); err != nil {
				return err
			}
			if count >= detectionLimit {
				return errDetectionConflict
			}
			if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&id); err != nil {
				return err
			}
		} else {
			var latest detectionVersion
			var err error
			latest, err = scanDetection(tx.QueryRow(ctx, `SELECT `+detectionFields+`
				FROM omnitrix.detection_versions WHERE tenant=$1 AND rule_id=$2 ORDER BY version DESC LIMIT 1`, p.Tenant, id))
			if err != nil {
				return err
			}
			if latest.State == "draft" || latest.Version == 2147483647 {
				return errDetectionConflict
			}
			version = latest.Version + 1
		}
		var err error
		created, err = scanDetection(tx.QueryRow(ctx, `INSERT INTO omnitrix.detection_versions
			(tenant,rule_id,version,definition,author) VALUES($1,$2,$3,$4,$5) RETURNING `+detectionFields,
			p.Tenant, id, version, input, p.actor()))
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "detection.draft_created", id, map[string]int{"version": version})
	})
	if err != nil {
		detectionError(w, err)
		return
	}
	reply(w, http.StatusCreated, created)
}

func detectionVersionNumber(w http.ResponseWriter, r *http.Request) (int, bool) {
	if !uuidPattern.MatchString(r.PathValue("id")) {
		problem(w, http.StatusNotFound, "Rule not found.")
		return 0, false
	}
	version, err := strconv.ParseInt(r.PathValue("version"), 10, 32)
	if err != nil || version < 1 {
		problem(w, http.StatusNotFound, "Version not found.")
		return 0, false
	}
	return int(version), true
}

func (s server) decideDetection(w http.ResponseWriter, r *http.Request, p session) {
	version, ok := detectionVersionNumber(w, r)
	if !ok {
		return
	}
	var input struct {
		Decision string `json:"decision"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if input.Decision != "publish" && input.Decision != "reject" {
		problem(w, http.StatusBadRequest, "Choose publish or reject.")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	var updated detectionVersion
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockDetectionWrites(ctx, tx, p.Tenant); err != nil {
			return err
		}
		current, err := scanDetection(tx.QueryRow(ctx, `SELECT `+detectionFields+`
			FROM omnitrix.detection_versions WHERE tenant=$1 AND rule_id=$2 AND version=$3 FOR UPDATE`, p.Tenant, id, version))
		if err != nil {
			return err
		}
		if current.Author == p.actor() || current.State != "draft" || (input.Decision == "publish" && current.TestedAt == nil) {
			return errDetectionConflict
		}
		state := "rejected"
		if input.Decision == "publish" {
			state = "published"
			if _, err := tx.Exec(ctx, `UPDATE omnitrix.detection_versions SET state='superseded'
				WHERE tenant=$1 AND rule_id=$2 AND state='published'`, p.Tenant, id); err != nil {
				return err
			}
		}
		updated, err = scanDetection(tx.QueryRow(ctx, `UPDATE omnitrix.detection_versions
			SET state=$4,reviewer=$5,decided_at=statement_timestamp() WHERE tenant=$1 AND rule_id=$2 AND version=$3 RETURNING `+detectionFields,
			p.Tenant, id, version, state, p.actor()))
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "detection."+state, id, map[string]int{"version": version})
	})
	if err != nil {
		detectionError(w, err)
		return
	}
	if !p.permits(eventsRead) {
		updated.LastDryRun = nil
	}
	reply(w, http.StatusOK, updated)
}

type dryRunResult struct {
	From      time.Time     `json:"from"`
	To        time.Time     `json:"to"`
	Scanned   int           `json:"scanned"`
	Matched   int           `json:"matched"`
	Truncated bool          `json:"truncated"`
	Examples  []dryRunEvent `json:"examples"`
}

type dryRunEvent struct {
	Evidence []dryRunEvent `json:"evidence,omitempty"`
	ID       string        `json:"id"`
	Source   string        `json:"source"`
	SourceID string        `json:"source_event_id"`
	Time     int64         `json:"time"`
}

func (s server) dryRunDetection(w http.ResponseWriter, r *http.Request, p session) {
	version, ok := detectionVersionNumber(w, r)
	if !ok {
		return
	}
	var input struct {
		Hours int `json:"hours"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if input.Hours < 1 || input.Hours > 168 {
		problem(w, http.StatusBadRequest, "Choose a lookback of 1 to 168 hours.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id := r.PathValue("id")
	result := dryRunResult{Examples: []dryRunEvent{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		item, err := scanDetection(tx.QueryRow(ctx, `SELECT `+detectionSummaryFields+`
			FROM omnitrix.detection_versions WHERE tenant=$1 AND rule_id=$2 AND version=$3`, p.Tenant, id, version))
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&result.To); err != nil {
			return err
		}
		result.From = result.To.Add(-time.Duration(input.Hours) * time.Hour)
		compiled := item.Definition.compile(id, version)
		if compiled.sequence != nil {
			var aliases []sequenceAlias
			if compiled.sequence.usesAliases() {
				entities, err := readEntityIndex(ctx, tx, p.Tenant, s.config.entities[p.Tenant])
				if err != nil {
					return err
				}
				aliases = compiled.sequence.aliases(entities)
			}
			if err := previewSequence(ctx, tx, p.Tenant, compiled.sequence, &result, aliases); err != nil {
				return err
			}
		} else {
			query := `SELECT id::text,source,source_event_id,(normalized->>'time')::bigint,
				(normalized->>'class_uid')::bigint,(normalized->>'activity_id')::bigint,(normalized->>'status_id')::bigint
				FROM omnitrix.events WHERE tenant=$1 AND received_at >= $2 AND received_at < $3`
			args := []any{p.Tenant, result.From, result.To, dryRunLimit + 1}
			if compiled.eventSource != "" {
				query += " AND source=$5"
				args = append(args, compiled.eventSource)
			}
			rows, err := tx.Query(ctx, query+" ORDER BY received_at DESC,id DESC LIMIT $4", args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				if result.Scanned == dryRunLimit {
					result.Truncated = true
					break
				}
				var match dryRunEvent
				var event normalizedEvent
				if err := rows.Scan(&match.ID, &match.Source, &match.SourceID, &match.Time, &event.ClassUID, &event.ActivityID, &event.StatusID); err != nil {
					return err
				}
				result.Scanned++
				if compiled.matches(event) {
					result.Matched++
					if len(result.Examples) < 20 {
						result.Examples = append(result.Examples, match)
					}
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if item.State == "draft" {
			changed, err := tx.Exec(ctx, `UPDATE omnitrix.detection_versions SET tested_at=statement_timestamp(), last_dry_run=$4
				WHERE tenant=$1 AND rule_id=$2 AND version=$3 AND state='draft'`, p.Tenant, id, version, result)
			if err != nil {
				return err
			}
			if changed.RowsAffected() == 0 {
				return errDetectionConflict
			}
		}
		return auditRead(ctx, tx, p, "detection.dry_run", id, map[string]any{
			"version": version, "from": result.From, "to": result.To,
			"scanned": result.Scanned, "matched": result.Matched, "truncated": result.Truncated,
		})
	})
	if err != nil {
		detectionError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}

func publishedDetections(ctx context.Context, tx pgx.Tx, tenant string) ([]rule, error) {
	rows, err := tx.Query(ctx, `SELECT rule_id::text,version,definition FROM omnitrix.detection_versions
		WHERE tenant=$1 AND state='published' ORDER BY rule_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []rule
	for rows.Next() {
		var id string
		var version int
		var d detectionDefinition
		if err := rows.Scan(&id, &version, &d); err != nil {
			return nil, err
		}
		if d.Enabled {
			rules = append(rules, d.compile(id, version))
		}
	}
	return rules, rows.Err()
}
