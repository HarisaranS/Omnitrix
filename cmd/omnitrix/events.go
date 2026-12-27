package main

import (
	"errors"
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

type eventListRecord struct {
	ID         string            `json:"id"`
	Source     string            `json:"source"`
	SourceID   string            `json:"source_event_id"`
	ReceivedAt time.Time         `json:"received_at"`
	AlertID    *string           `json:"alert_id,omitempty"`
	Event      eventListMetadata `json:"event"`
}

type eventListMetadata struct {
	Time     int64  `json:"time"`
	ClassUID int    `json:"class_uid"`
	Actor    string `json:"actor,omitempty"`
	Message  string `json:"message,omitempty"`
}

type eventEvidence struct {
	eventRow
	Raw string `json:"raw,omitempty"`
}

const eventColumns = `e.id::text, e.source, e.source_event_id, e.received_at, `
const eventAlertLink = `, (SELECT a.id::text FROM omnitrix.alerts a
    WHERE (a.tenant,a.event_id) = (e.tenant,e.id) ORDER BY a.created_at DESC, a.id DESC LIMIT 1)`
const eventFields = eventColumns + "e.normalized" + eventAlertLink
const eventListFields = eventColumns + `jsonb_build_object(
    'class_uid',e.normalized->'class_uid',
    'time',e.normalized->'time',
    'message',left(e.normalized->>'message',320),
    'actor',left(e.normalized->>'actor',240))`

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

func validEventFilters(text, actor, source string) bool {
	return !(len(text) > 160 || len(actor) > 256 || !utf8.ValidString(text) || !utf8.ValidString(actor) ||
		strings.ContainsRune(text, 0) || strings.ContainsRune(actor, 0) || (source != "" && !identifier.MatchString(source)))
}

func (s server) searchEvents(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	input := r.URL.Query()
	conditions, parseErr := parseHunt(input.Get("expression"))
	if parseErr != nil {
		problem(w, 400, parseErr.Error())
		return
	}
	summary := huntSummary{Fields: map[string][]huntValue{}}
	aggregate := input.Get("summary") == "1"
	source, actor := input.Get("source"), input.Get("actor")
	text := strings.TrimSpace(input.Get("q"))
	if !validEventFilters(text, actor, source) {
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
		if aggregate || len(conditions) > 0 {
			if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
				return err
			}
		}
		projection := eventFields
		if input.Get("view") == "records" {
			projection = eventListFields + ", NULL::text"
			if p.permits(alertsRead) {
				projection = eventListFields + eventAlertLink
			}
		}
		if aggregate {
			projection = huntProjection
		}
		query := `SELECT ` + projection + ` FROM omnitrix.events e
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
			// Keep paginated keyword searches on the ordered term index. A
			// generic plan starting from events can walk the whole source for a
			// rare term. Aggregate hunts retain the planner's choice of join.
			join := "JOIN omnitrix.events e ON (e.tenant,e.id) = (candidate.tenant,candidate.event_id)"
			if !aggregate {
				join = `JOIN LATERAL (SELECT * FROM omnitrix.events
           WHERE tenant=candidate.tenant AND id=candidate.event_id LIMIT 1) e ON true`
			}
			query = `SELECT ` + projection + ` FROM omnitrix.event_terms candidate ` + join + `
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
			filter(` AND e.entity_actor = $%d`, actor)
		}
		for _, condition := range conditions {
			filter(condition.clause, condition.value)
		}
		if aggregate {
			if err := summarizeHunt(ctx, tx, query, args, &summary); err != nil {
				return err
			}
			return auditRead(ctx, tx, p, "events.summarized", "", map[string]int{"conditions": len(conditions)})
		}
		if after != "" {
			filter(` AND (`+key+`) < (SELECT received_at,id FROM omnitrix.events WHERE tenant=$1 AND id=$%d)`, after)
		}
		ordering := "e.received_at DESC, e.id DESC"
		if text != "" {
			ordering = "candidate.received_at DESC, candidate.event_id DESC"
		}
		filter(` ORDER BY `+ordering+` LIMIT $%d`, limit+1)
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
		return auditRead(ctx, tx, p, "events.searched", "", map[string]any{"returned": min(len(result.Items), limit)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if aggregate {
		reply(w, 200, summary)
		return
	}
	if len(result.Items) > limit {
		result.Next = result.Items[limit-1].ID
		result.Items = result.Items[:limit]
	}
	if input.Get("view") == "records" {
		items := make([]eventListRecord, 0, len(result.Items))
		for _, item := range result.Items {
			items = append(items, eventListRecord{
				ID: item.ID, Source: item.Source, SourceID: item.SourceID, ReceivedAt: item.ReceivedAt, AlertID: item.AlertID,
				Event: eventListMetadata{Time: item.Event.Time, ClassUID: item.Event.ClassUID, Actor: item.Event.Actor, Message: item.Event.Message},
			})
		}
		reply(w, http.StatusOK, page[eventListRecord]{Items: items, Next: result.Next})
		return
	}
	reply(w, http.StatusOK, result)
}

func (s server) eventDetail(w http.ResponseWriter, r *http.Request, p session) {
	id := r.PathValue("id")
	ctx := r.Context()
	switch r.URL.Query().Get("view") {
	case "raw":
		s.eventRaw(w, r, p, id)
		return
	}
	includeRaw := r.URL.Query().Get("view") != "summary"
	var evidence eventEvidence
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT `+eventFields+`, CASE WHEN $3 THEN e.raw END FROM omnitrix.events e WHERE e.tenant=$1 AND e.id=$2`,
			p.Tenant, id, includeRaw).Scan(append(eventTargets(&evidence.eventRow), &raw)...)
		if err != nil {
			return err
		}
		if !p.permits(alertsRead) {
			evidence.AlertID = nil
		}
		evidence.Raw = string(raw)
		return auditRead(ctx, tx, p, "evidence.read", id, map[string]string{"entrypoint": "event_search"})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		s.archivedEvent(w, r, p, id)
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, evidence)
}

func (s server) eventRaw(w http.ResponseWriter, r *http.Request, p session, id string) {
	ctx := r.Context()
	var raw []byte
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT raw FROM omnitrix.events WHERE tenant=$1 AND id=$2`, p.Tenant, id).Scan(&raw); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "evidence.read", id, map[string]string{"entrypoint": "event_search", "view": "raw"})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		s.archivedEvent(w, r, p, id)
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]string{"raw": string(raw)})
}
