package main

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const closureEvidenceLimit = 100
const closureReportFields = "id::text,case_revision,created_at,author,disposition,report,evidence,evidence_limited"

type closureFields struct {
	Findings  string `json:"findings"`
	Actions   string `json:"actions_taken"`
	Impact    string `json:"impact,omitempty"`
	RootCause string `json:"root_cause,omitempty"`
	FollowUp  string `json:"follow_up,omitempty"`
}

func (f *closureFields) normalize() bool {
	for _, value := range []*string{&f.Findings, &f.Actions, &f.Impact, &f.RootCause, &f.FollowUp} {
		*value = strings.TrimSpace(*value)
		if utf8.RuneCountInString(*value) > 2000 ||
			strings.ContainsFunc(*value, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
			return false
		}
	}
	return f.Findings != "" && f.Actions != ""
}

type closureEvidence struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Label string `json:"label"`
	Href  string `json:"href,omitempty"`
}

type closureReport struct {
	ID          string            `json:"id"`
	Revision    int               `json:"case_revision"`
	CreatedAt   time.Time         `json:"created_at"`
	Author      string            `json:"author"`
	Disposition string            `json:"disposition"`
	Report      closureFields     `json:"report"`
	Evidence    []closureEvidence `json:"evidence"`
	Limited     bool              `json:"evidence_limited"`
}

func saveClosureReport(ctx context.Context, tx pgx.Tx, p session, caseID string, revision int, disposition string, fields closureFields) error {
	rows, err := tx.Query(ctx, `WITH opening AS (
		SELECT a.id,a.event_id FROM omnitrix.cases c
		JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
		WHERE c.tenant=$1 AND c.id=$2
	), linked AS (`+caseEvidenceLinksSQL+`), refs AS (
		SELECT 'alert' AS kind,id,0 AS priority FROM opening
		UNION ALL SELECT 'event',event_id,1 FROM opening
		UNION ALL SELECT 'artifact',id,2 FROM omnitrix.case_artifacts WHERE tenant=$1 AND case_id=$2
		UNION ALL SELECT 'alert',alert_id,3 FROM linked WHERE alert_id IS NOT NULL
		UNION ALL SELECT 'event',event_id,4 FROM linked WHERE event_id IS NOT NULL
	), selected AS (
		SELECT kind,id,min(priority) AS priority FROM refs GROUP BY kind,id
		ORDER BY min(priority),kind,id LIMIT $3
	)
	SELECT s.kind,s.id::text,coalesce(a.title,e.source_event_id,f.filename),''
	FROM selected s
	LEFT JOIN omnitrix.alerts a ON s.kind='alert' AND a.tenant=$1 AND a.id=s.id
	LEFT JOIN omnitrix.events e ON s.kind='event' AND e.tenant=$1 AND e.id=s.id
	LEFT JOIN omnitrix.case_artifacts f ON s.kind='artifact' AND f.tenant=$1 AND f.case_id=$2 AND f.id=s.id
	ORDER BY s.priority,s.kind,s.id`, p.Tenant, caseID, closureEvidenceLimit+1)
	if err != nil {
		return err
	}
	evidence, err := pgx.CollectRows(rows, pgx.RowToStructByPos[closureEvidence])
	if err != nil {
		return err
	}
	limited := len(evidence) > closureEvidenceLimit
	evidence = evidence[:min(len(evidence), closureEvidenceLimit)]
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO omnitrix.case_closure_reports
		(tenant,case_id,case_revision,author,disposition,report,evidence,evidence_limited)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
		p.Tenant, caseID, revision, p.actor(), disposition, fields, evidence, limited).Scan(&id)
	if err != nil {
		return err
	}
	return auditRead(ctx, tx, p, "case.closure_report_saved", caseID, map[string]any{
		"report_id": id, "case_revision": revision, "disposition": disposition,
	})
}

func (s server) listClosureReports(w http.ResponseWriter, r *http.Request, p session) {
	const limit = 10
	var before int64
	if cursor := r.URL.Query().Get("before"); cursor != "" {
		var err error
		before, err = strconv.ParseInt(cursor, 10, 32)
		if err != nil || before < 1 {
			problem(w, http.StatusBadRequest, "Invalid closure report cursor.")
			return
		}
	}
	ctx, caseID := r.Context(), r.PathValue("id")
	result := struct {
		Items []closureReport `json:"items"`
		Next  int             `json:"next,omitempty"`
	}{}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.cases WHERE tenant=$1 AND id=$2)", p.Tenant, caseID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return pgx.ErrNoRows
		}
		rows, err := tx.Query(ctx, `SELECT `+closureReportFields+`
			FROM omnitrix.case_closure_reports WHERE tenant=$1 AND case_id=$2 AND ($3::int=0 OR case_revision<$3)
			ORDER BY case_revision DESC LIMIT $4`, p.Tenant, caseID, before, limit+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[closureReport])
		if err != nil {
			return err
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			result.Next = result.Items[limit-1].Revision
		}
		for i := range result.Items {
			item := &result.Items[i]
			item.Evidence = slices.DeleteFunc(item.Evidence, func(ref closureEvidence) bool {
				return (ref.Kind == "alert" && !p.permits(alertsRead)) || ((ref.Kind == "event" || ref.Kind == "artifact") && !p.permits(eventsRead))
			})
			if !p.permits(alertsRead) || !p.permits(eventsRead) {
				item.Limited = false
			}
		}
		return nil
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}
