package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type eventRow struct {
	ID         string          `json:"id"`
	Source     string          `json:"source"`
	SourceID   string          `json:"source_event_id"`
	ReceivedAt time.Time       `json:"received_at"`
	Event      normalizedEvent `json:"event"`
	AlertID    *string         `json:"alert_id,omitempty"`
}

type eventEvidence struct {
	eventRow
	Raw string `json:"raw,omitempty"`
}

const eventFields = `e.id::text, e.source, e.source_event_id, e.received_at, e.normalized,
    (SELECT a.id::text FROM omnitrix.alerts a WHERE (a.tenant,a.event_id) = (e.tenant,e.id)
     ORDER BY a.created_at DESC, a.id DESC LIMIT 1)`

func eventTargets(item *eventRow) []any {
	return []any{&item.ID, &item.Source, &item.SourceID, &item.ReceivedAt, &item.Event, &item.AlertID}
}

func scanEvents(rows pgx.Rows) ([]eventRow, error) {
	defer rows.Close()
	items := []eventRow{}
	for rows.Next() {
		var item eventRow
		if err := rows.Scan(eventTargets(&item)...); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s server) searchEvents(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	input := r.URL.Query()
	source, actor := input.Get("source"), input.Get("actor")
	text := strings.TrimSpace(input.Get("q"))
	if len(text) > 160 || len(actor) > 256 || !utf8.ValidString(text) || !utf8.ValidString(actor) ||
		strings.ContainsRune(text, 0) || strings.ContainsRune(actor, 0) || (source != "" && !identifier.MatchString(source)) {
		problem(w, http.StatusBadRequest, "Invalid search parameters.")
		return
	}
	to := time.Now().UTC()
	if value := input.Get("to"); value != "" {
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			problem(w, http.StatusBadRequest, "Use an RFC3339 search end time.")
			return
		}
		to = parsed
	}
	from := to.Add(-24 * time.Hour)
	if value := input.Get("from"); value != "" {
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			problem(w, http.StatusBadRequest, "Use an RFC3339 search start time.")
			return
		}
		from = parsed
	}
	if !from.Before(to) || to.Sub(from) > 7*24*time.Hour {
		problem(w, http.StatusBadRequest, "Search a time range of up to seven days.")
		return
	}

	result := page[eventRow]{Items: []eventRow{}}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		query := `SELECT ` + eventFields + ` FROM omnitrix.events e
            WHERE e.tenant = $1 AND e.received_at >= $2 AND e.received_at < $3`
		key := "e.received_at,e.id"
		args := []any{p.Tenant, from, to}
		if text != "" {
			var terms []string
			if err := tx.QueryRow(ctx, `SELECT tsvector_to_array(to_tsvector('simple',$1))`, text).Scan(&terms); err != nil {
				return err
			}
			if len(terms) == 0 {
				return auditRead(ctx, tx, p, "events.searched", "", map[string]int{"returned": 0})
			}
			query = `SELECT ` + eventFields + ` FROM omnitrix.event_terms candidate
                JOIN omnitrix.events e ON (e.tenant,e.id) = (candidate.tenant,candidate.event_id)
                WHERE candidate.tenant=$1 AND candidate.received_at >= $2 AND candidate.received_at < $3
                AND candidate.term = $4 AND NOT EXISTS (
                    SELECT FROM unnest($5::text[]) AS requested(term)
                    WHERE NOT EXISTS (
                        SELECT FROM omnitrix.event_terms other
                        WHERE other.tenant=$1 AND other.term=requested.term
                        AND other.event_id=candidate.event_id AND other.received_at=candidate.received_at
                    )
                )`
			key = "candidate.received_at,candidate.event_id"
			args = append(args, terms[0], terms[1:])
		}
		filter := func(clause string, value any) {
			args = append(args, value)
			query += fmt.Sprintf(clause, len(args))
		}
		if source != "" {
			filter(` AND e.source = $%d`, source)
		}
		if actor != "" {
			filter(` AND e.normalized->>'actor' = $%d`, actor)
		}
		if after != "" {
			filter(` AND (`+key+`) < (SELECT received_at,id FROM omnitrix.events WHERE tenant=$1 AND id=$%d)`, after)
		}
		ordering := "e.received_at DESC, e.id DESC"
		if text != "" {
			ordering = "candidate.received_at DESC, candidate.event_id DESC"
		}
		filter(` ORDER BY `+ordering+` LIMIT $%d`, pageSize+1)
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		result.Items, err = scanEvents(rows)
		if err != nil {
			return err
		}
		if !p.permits(alertsRead) {
			for i := range result.Items {
				result.Items[i].AlertID = nil
			}
		}
		return auditRead(ctx, tx, p, "events.searched", "", map[string]any{"returned": min(len(result.Items), pageSize)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > pageSize {
		result.Next = result.Items[pageSize-1].ID
		result.Items = result.Items[:pageSize]
	}
	reply(w, http.StatusOK, result)
}

func (s server) eventDetail(w http.ResponseWriter, r *http.Request, p session) {
	id := r.PathValue("id")
	ctx := r.Context()
	var evidence eventEvidence
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT `+eventFields+`, e.raw FROM omnitrix.events e WHERE e.tenant=$1 AND e.id=$2`,
			p.Tenant, id).Scan(append(eventTargets(&evidence.eventRow), &raw)...)
		if err != nil {
			return err
		}
		if !p.permits(alertsRead) {
			evidence.AlertID = nil
		}
		evidence.Raw = string(raw)
		return auditRead(ctx, tx, p, "evidence.read", id, map[string]string{"entrypoint": "event_search"})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, evidence)
}

type investigation struct {
	Actor         string     `json:"actor,omitempty"`
	WindowMinutes int        `json:"window_minutes"`
	Related       []eventRow `json:"related"`
	Truncated     bool       `json:"truncated"`
}

func (s server) investigation(w http.ResponseWriter, r *http.Request, p session) {
	id := r.PathValue("id")
	ctx := r.Context()
	result := investigation{WindowMinutes: 15, Related: []eventRow{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var seedID string
		var seedTime int64
		err := tx.QueryRow(ctx, `SELECT e.id::text, coalesce(e.normalized->>'actor',''), (e.normalized->>'time')::bigint
			FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id) = (e.tenant,e.id)
			WHERE a.tenant=$1 AND a.id=$2`, p.Tenant, id).Scan(&seedID, &result.Actor, &seedTime)
		if err != nil {
			return err
		}
		result.Related, result.Truncated, err = relatedEvents(ctx, tx, p.Tenant, seedID, result.Actor, seedTime, result.WindowMinutes, pageSize)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "investigation.read", id, map[string]int{"related_count": len(result.Related)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func relatedEvents(ctx context.Context, tx pgx.Tx, tenant, seedID, actor string, seedTime int64, minutes, limit int) ([]eventRow, bool, error) {
	if strings.TrimSpace(actor) == "" {
		return []eventRow{}, false, nil
	}
	window := int64(minutes) * time.Minute.Milliseconds()
	rows, err := tx.Query(ctx, `SELECT `+eventFields+` FROM omnitrix.events e
        WHERE e.tenant=$1 AND e.normalized->>'actor'=$2 AND e.id<>$3
        AND (e.normalized->>'time')::bigint BETWEEN $4 AND $5
        ORDER BY (e.normalized->>'time')::bigint DESC, e.id DESC LIMIT $6`,
		tenant, actor, seedID, seedTime-window, seedTime+window, limit+1)
	if err != nil {
		return nil, false, err
	}
	events, err := scanEvents(rows)
	if err != nil {
		return nil, false, err
	}
	truncated := len(events) > limit
	return events[:min(len(events), limit)], truncated, nil
}
