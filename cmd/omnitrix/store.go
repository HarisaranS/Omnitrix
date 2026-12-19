package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type store struct {
	pool *pgxpool.Pool
}

func (s store) transaction(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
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
	Index  int    `json:"index"`
	ID     string `json:"id,omitempty"`
	Status string `json:"status"`
}

var errBacklog = errors.New("tenant intake backlog is full")

const backlogLimit = 20000

func (s store) ingest(ctx context.Context, c collector, records []json.RawMessage) ([]intakeResult, error) {
	results := make([]intakeResult, len(records))
	err := s.transaction(ctx, c.Tenant, func(tx pgx.Tx) error {
		// Serialize capacity checks and concurrent retries within this tenant only.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, c.Tenant); err != nil {
			return err
		}
		accepted := 0
		for i, data := range records {
			result := &results[i]
			result.Index = i
			var record ingestRecord
			if !utf8.Valid(data) || decodeStrict(bytes.NewReader(data), &record) != nil ||
				!identifier.MatchString(record.ID) || len(record.Raw) > 16<<10 {
				result.Status = "invalid"
				continue
			}
			result.ID = record.ID
			var event normalizedEvent
			if err := decodeStrict(bytes.NewReader(record.Event), &event); err != nil || !event.valid() {
				result.Status = "invalid"
				continue
			}
			tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.events (tenant, source, source_event_id, normalized, raw)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant, source, source_event_id) DO NOTHING`,
				c.Tenant, c.Source, record.ID, event, []byte(record.Raw))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				result.Status = "accepted"
				accepted++
				continue
			}
			var identical bool
			err = tx.QueryRow(ctx, `SELECT normalized = $4 AND raw IS NOT DISTINCT FROM $5
				FROM omnitrix.events WHERE tenant = $1 AND source = $2 AND source_event_id = $3`,
				c.Tenant, c.Source, record.ID, event, []byte(record.Raw)).Scan(&identical)
			if err != nil {
				return err
			}
			result.Status = "conflict"
			if identical {
				result.Status = "duplicate"
			}
		}
		if accepted == 0 {
			return nil
		}
		var pending int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id FROM omnitrix.events
			WHERE tenant = $1 AND processed_at IS NULL LIMIT $2) AS pending`, c.Tenant, backlogLimit+1).Scan(&pending)
		if err != nil {
			return err
		}
		if pending > backlogLimit {
			return errBacklog
		}
		return audit(ctx, tx, c.Tenant, "collector:"+c.Source, "events.accepted", c.Source, map[string]int{"accepted": accepted})
	})
	return results, err
}

func (s store) process(ctx context.Context, tenant string, rules []rule) (int, error) {
	var processed int
	err := s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, normalized FROM omnitrix.events
			WHERE tenant = $1 AND processed_at IS NULL ORDER BY received_at, id LIMIT 64 FOR UPDATE SKIP LOCKED`, tenant)
		if err != nil {
			return err
		}
		type pendingEvent struct {
			id    string
			event normalizedEvent
		}
		var events []pendingEvent
		for rows.Next() {
			var event pendingEvent
			if err := rows.Scan(&event.id, &event.event); err != nil {
				rows.Close()
				return err
			}
			events = append(events, event)
		}
		if err := rows.Err(); err != nil || len(events) == 0 {
			return err
		}
		batch := &pgx.Batch{}
		ids := make([]string, 0, len(events))
		for _, event := range events {
			ids = append(ids, event.id)
			for _, rule := range rules {
				if rule.matches(event.event) {
					batch.Queue(`INSERT INTO omnitrix.alerts (tenant, event_id, rule_id, rule_version, title, severity)
						VALUES ($1, $2, $3, $4, $5, $6)
						ON CONFLICT (tenant, event_id, rule_id, rule_version) DO NOTHING`,
						tenant, event.id, rule.ID, rule.Version, rule.Title, rule.Level)
				}
			}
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
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	CaseID      *string   `json:"case_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	RuleID      string    `json:"rule_id"`
	RuleVersion int       `json:"rule_version"`
}

type alertDetail struct {
	alertRow
	EventID    string          `json:"event_id"`
	Source     string          `json:"source"`
	SourceID   string          `json:"source_event_id"`
	ReceivedAt time.Time       `json:"received_at"`
	Event      normalizedEvent `json:"event"`
	Raw        string          `json:"raw,omitempty"`
}

type caseRow struct {
	ID        string    `json:"id"`
	AlertID   string    `json:"alert_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Note      string    `json:"note"`
	Revision  int       `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

func scanCase(row pgx.Row) (caseRow, error) {
	var item caseRow
	err := row.Scan(&item.ID, &item.AlertID, &item.Title, &item.Severity, &item.Status, &item.Note, &item.Revision, &item.UpdatedAt)
	return item, err
}
