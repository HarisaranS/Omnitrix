package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type caseActivityEntry struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	CreatedAt time.Time      `json:"created_at"`
	Actor     *string        `json:"actor,omitempty"`
	Detail    activityDetail `json:"detail"`
}

type activityDetail struct {
	ArtifactID    *string `json:"artifact_id,omitempty"`
	TaskTitle     *string `json:"task_title,omitempty"`
	TaskOwner     *string `json:"task_owner,omitempty"`
	Note          *string `json:"note,omitempty"`
	AlertID       *string `json:"alert_id,omitempty"`
	EventID       *string `json:"event_id,omitempty"`
	Label         *string `json:"label,omitempty"`
	PreviousOwner *string `json:"previous_owner,omitempty"`
	NewOwner      *string `json:"new_owner,omitempty"`
	Playbook      *string `json:"playbook,omitempty"`
	RunID         *string `json:"run_id,omitempty"`
	IssueKey      *string `json:"issue_key,omitempty"`
	IssueURL      *string `json:"issue_url,omitempty"`
}

var activityKey = regexp.MustCompile(`^(?:(?:audit|entry|sequence|task|closure):[a-f0-9-]{36}|owner:[0-9]{10}|legacy:note)$`)

// Read only the public columns of audit. Notes and evidence details come from
// explicitly scoped case records, never from the unredacted audit JSON.
const activityQuery = `WITH target AS (
	SELECT id,alert_id,note,updated_at FROM omnitrix.cases WHERE tenant=$1 AND id=$2
), activity AS (
	SELECT 'entry:'||x.id::text AS key,x.created_at AS at,x.kind,x.actor,
		jsonb_strip_nulls(jsonb_build_object('note',x.note,'alert_id',x.alert_id::text,'event_id',x.event_id::text,
			'label',coalesce(a.title,e.source_event_id))) AS detail
	FROM target c JOIN omnitrix.case_activity x ON x.tenant=$1 AND x.case_id=c.id
	LEFT JOIN omnitrix.alerts a ON a.tenant=$1 AND a.id=x.alert_id AND $4
	LEFT JOIN omnitrix.events e ON e.tenant=$1 AND e.id=x.event_id AND $3
	WHERE (x.alert_id IS NULL OR $4) AND (x.event_id IS NULL OR $3)
		AND (x.kind NOT IN ('jira_comment_in','jira_comment_out') OR $5)
	UNION ALL
	SELECT 'audit:'||log.evidence_id::text,log.created_at,log.action,log.actor,
		jsonb_build_object('artifact_id',f.id::text,'label',f.filename)
	FROM target c JOIN omnitrix.case_artifacts f ON (f.tenant,f.case_id)=($1,c.id) AND $3
	JOIN omnitrix.audit log ON log.tenant=$1 AND log.resource=f.id::text
		AND log.action IN (` + artifactCustodyActions + `)
	UNION ALL
	SELECT 'closure:'||r.id::text,r.created_at,'closure_report_saved',r.author,
		jsonb_build_object('label',r.disposition)
	FROM target c JOIN omnitrix.case_closure_reports r ON (r.tenant,r.case_id)=($1,c.id)
	UNION ALL
	SELECT 'task:'||x.id::text,x.created_at,x.kind,x.actor,
		jsonb_strip_nulls(jsonb_build_object('task_title',x.title,'task_owner',x.owner))
	FROM target c JOIN omnitrix.case_task_activity x ON (x.tenant,x.case_id)=($1,c.id)
	UNION ALL
	SELECT 'sequence:'||m.id::text,a.created_at,m.kind,NULL::text,
		jsonb_build_object('event_id',e.id::text,'label',e.source_event_id)
	FROM target c JOIN omnitrix.alerts a ON a.tenant=$1 AND (
		a.id=c.alert_id OR a.triage_case_id=c.id OR EXISTS (
			SELECT FROM omnitrix.case_activity x WHERE x.tenant=$1 AND x.case_id=c.id AND x.alert_id=a.id
		))
	CROSS JOIN LATERAL (
		SELECT m.id,m.event_id,'sequence_evidence' AS kind FROM omnitrix.alert_sequence_events m
		WHERE (m.tenant,m.alert_id)=(a.tenant,a.id)
		UNION ALL
		SELECT a.id,a.event_id,'sequence_success' WHERE a.id<>c.alert_id AND EXISTS (
			SELECT FROM omnitrix.alert_sequence_events m WHERE (m.tenant,m.alert_id)=(a.tenant,a.id)
		)
	) m
	JOIN omnitrix.events e ON e.tenant=$1 AND e.id=m.event_id
	WHERE $3 AND $4
	UNION ALL
	SELECT 'owner:'||lpad(h.revision::text,10,'0'),h.created_at,
		CASE WHEN h.new_owner IS NULL THEN 'assignment_cleared'
		     WHEN h.previous_owner IS NULL THEN 'assignment_added' ELSE 'handoff' END,
		h.actor,jsonb_strip_nulls(jsonb_build_object('note',h.note,'previous_owner',h.previous_owner,'new_owner',h.new_owner))
	FROM target c JOIN omnitrix.case_assignments h ON h.tenant=$1 AND h.case_id=c.id
	UNION ALL
	SELECT 'audit:'||log.evidence_id::text,log.created_at,log.action,log.actor,
		jsonb_strip_nulls(jsonb_build_object(
			'alert_id',CASE WHEN log.action='case.opened' AND $4 THEN a.id::text END,
			'event_id',CASE WHEN log.action='case.opened' AND $3 THEN a.event_id::text END,
			'label',CASE WHEN log.action='case.opened' AND $4 THEN a.title END,
			'issue_key',d.issue_key,'issue_url',d.issue_url))
	FROM target c JOIN omnitrix.audit log ON log.tenant=$1 AND log.resource=c.id::text
	LEFT JOIN omnitrix.alerts a ON a.tenant=$1 AND a.id=c.alert_id AND ($3 OR $4) AND log.action='case.opened'
	LEFT JOIN omnitrix.case_deliveries d ON d.tenant=$1 AND d.case_id=c.id AND d.kind='jira'
		AND log.action='integration.jira_delivered' AND $5
	WHERE log.action IN ('case.opened','case.updated','case.sla_escalated','case.alert_group_linked','case.evidence_export_released')
		OR ($5 AND log.action IN ('integration.slack_queued','integration.slack_retrying','integration.slack_delivered',
			'integration.slack_failed','integration.jira_queued','integration.jira_retrying','integration.jira_delivered','integration.jira_failed','integration.jira_status_imported','integration.jira_status_exported','integration.jira_status_reconciled',
			'integration.jira_comment_retrying','integration.jira_comment_delivered','integration.jira_comment_failed',
			'integration.jira_sync_delayed','integration.jira_sync_recovered'))
	UNION ALL
	SELECT 'audit:'||log.evidence_id::text,log.created_at,log.action,log.actor,
		jsonb_build_object('playbook',run.playbook,'run_id',run.id::text,'playbook_title',nullif(run.authored_title,''))
	FROM target c JOIN omnitrix.responses run ON run.tenant=$1 AND run.case_id=c.id AND run.reason<>'' AND run.parent_run IS NULL
	JOIN omnitrix.audit log ON log.tenant=$1 AND log.resource=run.id::text
	WHERE log.action IN ('response.requested','response.approved','response.queued','response.waiting','response.resumed','response.retry_scheduled','response.error_path_executed','response.cancelled','response.executed','response.rejected','response.rolled_back','response.expired','response.failed','response.step_conflict','response.step_retrying','response.step_rolled_back','response.step_applied','response.step_skipped')
	UNION ALL
	SELECT 'legacy:note',coalesce((SELECT created_at FROM omnitrix.audit WHERE tenant=$1
		AND resource=c.id::text AND action='case.updated' ORDER BY created_at DESC LIMIT 1),c.updated_at),'disposition_note',NULL,jsonb_build_object('note',c.note)
	FROM target c WHERE c.note<>'' AND NOT EXISTS (
		SELECT FROM omnitrix.case_activity x WHERE x.tenant=$1 AND x.case_id=c.id AND x.kind='disposition_note')
)
SELECT key,kind,at,actor,detail FROM activity
WHERE ($6::timestamptz IS NULL OR (at,key COLLATE "C")<($6,$7::text COLLATE "C"))
ORDER BY at DESC,key COLLATE "C" DESC LIMIT $8`

// Keep discussion refreshes independent of the full audit and evidence union.
const discussionQuery = `SELECT 'entry:'||id::text,kind,created_at,actor,jsonb_build_object('note',note)
 FROM omnitrix.case_activity
 WHERE tenant=$1 AND case_id=$2 AND kind='note'
 AND ($3::timestamptz IS NULL OR (created_at,id)<($3,nullif($4,'')::uuid))
 ORDER BY created_at DESC,id DESC LIMIT $5`

func (s server) caseTimeline(w http.ResponseWriter, r *http.Request, p session) {
	var before *time.Time
	var key string
	if token := r.URL.Query().Get("after"); token != "" {
		if len(token) > 160 {
			problem(w, http.StatusBadRequest, "Invalid timeline cursor.")
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(token)
		stamp, k, found := strings.Cut(string(raw), "|")
		at, timeErr := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || timeErr != nil || !found || !activityKey.MatchString(k) {
			problem(w, http.StatusBadRequest, "Invalid timeline cursor.")
			return
		}
		if r.URL.Query().Get("view") == "discussion" && (!strings.HasPrefix(k, "entry:") || !uuidPattern.MatchString(strings.TrimPrefix(k, "entry:"))) {
			problem(w, 400, "Invalid discussion cursor.")
			return
		}
		before, key = &at, k
	}
	id, ctx := r.PathValue("id"), r.Context()
	result := page[caseActivityEntry]{Items: []caseActivityEntry{}}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.cases WHERE tenant=$1 AND id=$2", p.Tenant, id).Scan(&exists); err != nil {
			return err
		}
		query := activityQuery
		args := []any{p.Tenant, id, p.permits(eventsRead), p.permits(alertsRead) && p.permits(eventsRead), p.permits(caseCoordinate), before, key, pageSize + 1}
		if r.URL.Query().Get("view") == "discussion" {
			query = discussionQuery
			args = []any{p.Tenant, id, before, strings.TrimPrefix(key, "entry:"), pageSize + 1}
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (caseActivityEntry, error) {
			var item caseActivityEntry
			err := row.Scan(&item.ID, &item.Kind, &item.CreatedAt, &item.Actor, &item.Detail)
			return item, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > pageSize {
		result.Items = result.Items[:pageSize]
		last := result.Items[pageSize-1]
		result.Next = base64.RawURLEncoding.EncodeToString([]byte(last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID))
	}
	reply(w, http.StatusOK, result)
}

var errEvidenceLimit = errors.New("case evidence limit reached")

func (s server) appendCaseActivity(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Kind string `json:"kind"`
		Note string `json:"note"`
		ID   string `json:"id"`
	}
	if !readJSON(w, r, 32<<10, &input) {
		return
	}
	input.Note = strings.TrimSpace(input.Note)
	var kind string
	var alertID, eventID any
	switch input.Kind {
	case "note":
		if input.Note == "" || utf8.RuneCountInString(input.Note) > 4000 || strings.ContainsRune(input.Note, 0) || input.ID != "" {
			problem(w, http.StatusBadRequest, "Enter an analyst note of up to 4000 characters.")
			return
		}
		kind = "note"
	case "alert", "event":
		if !p.permits(eventsRead) || (input.Kind == "alert" && !p.permits(alertsRead)) {
			problem(w, http.StatusForbidden, "Your membership does not permit linking this evidence.")
			return
		}
		if !uuidPattern.MatchString(input.ID) || input.Note != "" {
			problem(w, http.StatusBadRequest, "Use an alert or event UUID.")
			return
		}
		if input.Kind == "alert" {
			kind, alertID = "alert_linked", input.ID
		} else {
			kind, eventID = "event_linked", input.ID
		}
	default:
		problem(w, http.StatusBadRequest, "Choose a note, alert, or event.")
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	created := false
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var primaryAlert, primaryEvent string
		if err := tx.QueryRow(ctx, `SELECT c.alert_id::text,a.event_id::text FROM omnitrix.cases c
			JOIN omnitrix.alerts a ON a.tenant=c.tenant AND a.id=c.alert_id
			WHERE c.tenant=$1 AND c.id=$2 FOR UPDATE OF c`, p.Tenant, id).Scan(&primaryAlert, &primaryEvent); err != nil {
			return err
		}
		if kind != "note" {
			if (kind == "alert_linked" && input.ID == primaryAlert) || (kind == "event_linked" && input.ID == primaryEvent) {
				return nil
			}
			if kind == "alert_linked" {
				var exists int
				if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.alerts WHERE tenant=$1 AND id=$2", p.Tenant, input.ID).Scan(&exists); err != nil {
					return err
				}
			} else {
				var exists int
				if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.events WHERE tenant=$1 AND id=$2", p.Tenant, input.ID).Scan(&exists); err != nil {
					return err
				}
			}
			var count int
			var already bool
			if err := tx.QueryRow(ctx, `SELECT count(*),coalesce(bool_or(alert_id=$3::uuid OR event_id=$4::uuid),false)
				FROM omnitrix.case_activity WHERE tenant=$1 AND case_id=$2 AND (alert_id IS NOT NULL OR event_id IS NOT NULL)`,
				p.Tenant, id, alertID, eventID).Scan(&count, &already); err != nil {
				return err
			}
			if already {
				return nil
			}
			if count >= 200 {
				return errEvidenceLimit
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity (tenant,case_id,kind,actor,note,alert_id,event_id)
			VALUES($1,$2,$3,$4,nullif($5,''),$6,$7)`, p.Tenant, id, kind, p.actor(), input.Note, alertID, eventID)
		if err != nil {
			return err
		}
		created = true
		return auditRead(ctx, tx, p, "case."+kind, id, map[string]string{"evidence_id": input.ID})
	})
	if errors.Is(err, errEvidenceLimit) {
		problem(w, http.StatusConflict, "This case reached the linked evidence limit.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	reply(w, status, struct{}{})
}

func saveDispositionActivity(ctx context.Context, tx pgx.Tx, p session, id, previous, note string, previousAt time.Time) error {
	if previous == note {
		return nil
	}
	if previous != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity(tenant,case_id,kind,note,created_at)
			SELECT $1,$2,'disposition_note',$3,$4 WHERE NOT EXISTS (
				SELECT FROM omnitrix.case_activity WHERE tenant=$1 AND case_id=$2 AND kind='disposition_note')`,
			p.Tenant, id, previous, previousAt); err != nil {
			return err
		}
	}
	if note == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity(tenant,case_id,kind,actor,note)
		VALUES($1,$2,'disposition_note',$3,$4)`, p.Tenant, id, p.actor(), note)
	return err
}
