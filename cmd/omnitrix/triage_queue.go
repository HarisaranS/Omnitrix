package main

import (
	"fmt"
	"net/http"
	"slices"
	"time"
)

type triageQuery struct {
	sla      string
	priority bool
	at       time.Time
}

func readTriageQuery(w http.ResponseWriter, r *http.Request, after string, alertQueue, casesVisible bool) (triageQuery, bool) {
	values := r.URL.Query()
	sort, sla := values.Get("sort"), values.Get("sla")
	q := triageQuery{sla: sla, priority: sort == "priority", at: time.Now().UTC()}
	if (sort != "" && sort != "newest" && sort != "priority") ||
		(!slices.Contains([]string{"", "pending", "within_sla", "due_soon", "overdue", "met", "missed"}, sla) &&
			!(alertQueue && sla == "unlinked")) || (!casesVisible && sla != "") {
		problem(w, http.StatusBadRequest, "Invalid queue sort or SLA filter.")
		return q, false
	}
	if value := values.Get("at"); value != "" {
		at, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || after == "" || !q.ranked() || at.After(q.at) {
			problem(w, http.StatusBadRequest, "Invalid queue reference time.")
			return q, false
		}
		q.at = at
	}
	return q, true
}

func (q triageQuery) ranked() bool {
	return q.priority || q.sla != ""
}

func rankedQueueSQL(candidates, sla, priority, at string) string {
	// The same conditions and point values are used to display the score.
	return fmt.Sprintf(`WITH candidates AS (%s), classified AS (
		SELECT id, created_at, severity, priority_review,
			CASE WHEN status IS NULL THEN 'unlinked'
				WHEN sla_deadline IS NULL THEN 'pending'
				WHEN status IN ('confirmed','benign') THEN
					CASE WHEN coalesce(resolved_at,updated_at)<=sla_deadline THEN 'met' ELSE 'missed' END
				WHEN sla_deadline<=%s THEN 'overdue'
				WHEN sla_deadline<=%s+%d*interval '1 second' THEN 'due_soon'
				ELSE 'within_sla' END AS bucket,
			status IN ('open','investigating') AS active
		FROM candidates
	), ranked AS (
		SELECT id,created_at,bucket,CASE WHEN %s THEN
			CASE severity WHEN 'critical' THEN %d WHEN 'high' THEN %d WHEN 'medium' THEN %d ELSE %d END
			+ CASE bucket WHEN 'overdue' THEN %d WHEN 'due_soon' THEN %d ELSE 0 END
			+ CASE WHEN active AND priority_review THEN %d ELSE 0 END
			ELSE 0 END AS score
		FROM classified
	), queued AS (
		SELECT id,created_at,score FROM ranked
		WHERE (%s='' OR bucket=%s) AND ($2='' OR (score,created_at,id) <
			(SELECT score,created_at,id FROM ranked WHERE id=nullif($2,'')::uuid))
		ORDER BY score DESC,created_at DESC,id DESC LIMIT $3
	) `, candidates, at, at, int(triageSoonWindow.Seconds()), priority,
		triageCritical, triageHigh, triageMedium, triageLow, triageOverdue, triageSoon, triageReview, sla, sla)
}
