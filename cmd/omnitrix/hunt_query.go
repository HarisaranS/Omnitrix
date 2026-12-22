package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

var huntFields = map[string]string{
	"source": "e.source", "source_event_id": "e.source_event_id",
	"actor": "e.normalized->>'actor'", "message": "e.normalized->>'message'",
	"class_uid": "e.normalized->>'class_uid'", "activity_id": "e.normalized->>'activity_id'", "status_id": "e.normalized->>'status_id'",
}
var huntLine = regexp.MustCompile(`^([a-z_]+)\s*(!=|=|~)\s*(.+)$`)

type huntCondition struct{ clause, value string }

// Only constant SQL expressions leave this parser. Values are bound by searchEvents.
func parseHunt(input string) ([]huntCondition, error) {
	if len(input) > 2048 || !utf8.ValidString(input) {
		return nil, fmt.Errorf("Use up to 2048 bytes of query text.")
	}
	var conditions []huntCondition
	for i, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := huntLine.FindStringSubmatch(line)
		if m == nil || huntFields[m[1]] == "" {
			return nil, fmt.Errorf("Line %d needs a supported field, operator and value.", i+1)
		}
		value := m[3]
		if strings.HasPrefix(value, `"`) && json.Unmarshal([]byte(value), &value) != nil {
			return nil, fmt.Errorf("Invalid quoted value on line %d.", i+1)
		}
		if value == "" || len(value) > 512 || strings.ContainsRune(value, 0) || len(conditions) >= 12 {
			return nil, fmt.Errorf("Use up to 12 conditions with values of 1–512 bytes. Check line %d.", i+1)
		}
		field := "(" + huntFields[m[1]] + ")"
		clause := " AND " + field + " " + m[2] + " $%d"
		if m[2] == "~" {
			clause = " AND strpos(lower(" + field + "),lower($%d::text)) > 0"
		}
		conditions = append(conditions, huntCondition{clause, value})
	}
	return conditions, nil
}

type huntSummary struct {
	Bins   [24]int64              `json:"bins"`
	Fields map[string][]huntValue `json:"fields"`
}
type huntValue struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// Match the browser's ceil-rounded millisecond boundaries, including sub-ms receipts.
const huntProjection = `e.source, e.normalized->>'actor' actor,
 e.normalized->>'class_uid' class_uid,e.normalized->>'activity_id' activity_id,e.normalized->>'status_id' status_id,
 floor(floor(extract(epoch from (e.received_at-$2::timestamptz))*1000)*24 /
 (extract(epoch from ($3::timestamptz-$2::timestamptz))*1000))::int bucket`

func summarizeHunt(ctx context.Context, tx pgx.Tx, query string, args []any, summary *huntSummary) error {
	rows, err := tx.Query(ctx, `WITH matches AS (`+query+`), counts AS (
 SELECT bucket,source,actor,class_uid,activity_id,status_id,count(*) n FROM matches
 GROUP BY GROUPING SETS ((bucket),(source),(actor),(class_uid),(activity_id),(status_id))
 ), ranked AS (
 SELECT bucket,case when source is not null then 'source' when actor is not null then 'actor'
 when class_uid is not null then 'class_uid' when activity_id is not null then 'activity_id'
 when status_id is not null then 'status_id' end field,
 coalesce(source,actor,class_uid,activity_id,status_id) val,n FROM counts
 ) SELECT coalesce(bucket,-1),coalesce(field,''),coalesce(val,''),n FROM (
 SELECT *,row_number() over(partition by field order by n desc,val) pos FROM ranked
 ) x WHERE bucket is not null OR (val<>'' AND pos<=10) ORDER BY field,pos`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var bucket int
		var field string
		var v huntValue
		if err := rows.Scan(&bucket, &field, &v.Value, &v.Count); err != nil {
			return err
		}
		if bucket >= 0 && bucket < len(summary.Bins) {
			summary.Bins[bucket] = v.Count
		} else if field != "" {
			summary.Fields[field] = append(summary.Fields[field], v)
		}
	}
	return rows.Err()
}
