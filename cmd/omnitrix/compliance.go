package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
)

const evidenceLimit = 50

type evidenceRef struct {
	Kind  string    `json:"kind"`
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Label string    `json:"label"`
	Href  string    `json:"href"`
}

type evidenceSection struct {
	Control   string        `json:"control"`
	Title     string        `json:"title"`
	Evidence  []evidenceRef `json:"evidence"`
	Truncated bool          `json:"truncated"`
}

type complianceReport struct {
	Version   int               `json:"version"`
	Framework string            `json:"framework"`
	Edition   string            `json:"edition"`
	Tenant    string            `json:"tenant"`
	From      time.Time         `json:"from"`
	To        time.Time         `json:"to"`
	Generated time.Time         `json:"generated_at"`
	Scope     string            `json:"scope"`
	Sections  []evidenceSection `json:"sections"`
}

type evidenceControl struct {
	id, title, kind string
	actions         []string
}

type evidenceFramework struct {
	edition  string
	scope    string
	controls []evidenceControl
}

var evidenceFrameworks = map[string]evidenceFramework{
	"soc2": {edition: "2017 Trust Services Criteria (2022 points of focus)", controls: []evidenceControl{
		{"CC7.2", "Security monitoring", "event", nil},
		{"CC7.3", "Security event evaluation", "case", nil},
		{"CC7.4", "Incident response activity", "audit", []string{"case.opened", "case.updated", "case.assigned", "case.handed_off", "case.unassigned", "case.sla_escalated", "case.alert_group_linked", "case.task_added", "case.task_updated", "case.task_completed", "case.task_reopened", "case.closure_report_saved", "evidence.artifact_uploaded", "evidence.artifact_released", "evidence.artifact_integrity_failed", "evidence.artifact_exported", "case.evidence_export_released", "evidence.signing_key_registered", "evidence.signing_key_rotated", "evidence.signing_key_revoked", "evidence.trust_key_registered", "evidence.trust_key_rotated", "evidence.trust_key_revoked", "response.approved", "response.executed", "response.rolled_back"}},
	}},
	"iso27001": {edition: "ISO/IEC 27001:2022 Annex A", controls: []evidenceControl{
		{"A.8.16", "Monitoring activities", "event", nil},
		{"A.5.25", "Assessment of security events", "case", nil},
		{"A.5.26", "Incident response activity", "audit", []string{"case.updated", "case.assigned", "case.handed_off", "case.unassigned", "case.sla_escalated", "case.alert_group_linked", "case.task_added", "case.task_updated", "case.task_completed", "case.task_reopened", "case.closure_report_saved", "evidence.artifact_uploaded", "evidence.artifact_released", "evidence.artifact_integrity_failed", "evidence.artifact_exported", "case.evidence_export_released", "evidence.signing_key_registered", "evidence.signing_key_rotated", "evidence.signing_key_revoked", "evidence.trust_key_registered", "evidence.trust_key_rotated", "evidence.trust_key_revoked", "response.approved", "response.executed", "response.rolled_back"}},
		{"A.8.15", "Logging and evidence access", "audit", []string{"events.accepted", "case.notification_read", "evidence.read", "investigation.read", "investigation.graph_read", "events.searched", "mssp.access", "entity.aliases_created", "entity.aliases_updated", "entity.aliases_deleted", "entity.alias_suggestion_approved", "entity.alias_suggestion_rejected", "entity.alias_suggestion_reopened", "entity.alias_suggestion_rolled_back"}},
	}},
	"pcidss": {
		edition: "PCI DSS v4.0.1",
		scope:   "Confirm which systems are in the cardholder data environment. Alert samples do not establish log completeness or daily review.",
		controls: []evidenceControl{
			{"10.4", "Alerting events for log review", "event", nil},
			{"10.4.3", "Investigation of exceptions and anomalies", "case", nil},
			{"12.10.5", "Monitoring and incident response activity", "audit", []string{"case.opened", "case.assigned", "case.updated", "case.sla_escalated", "case.closure_report_saved", "response.executed", "response.rolled_back"}},
		},
	},
	"hipaa": {
		edition: "HIPAA Security Rule · 45 CFR Part 164, Subpart C",
		scope:   "Confirm which systems handle electronic protected health information. Restrict downloaded reports to authorized recipients. This report does not determine breach notification obligations.",
		controls: []evidenceControl{
			{"§164.308(a)(1)(ii)(D)", "System activity review samples", "event", nil},
			{"§164.308(a)(6)(ii)", "Security incident handling and outcomes", "case", nil},
			{"§164.312(b)", "Recorded system activity and evidence access", "audit", []string{"events.accepted", "events.searched", "evidence.read", "investigation.read", "investigation.graph_read", "case.opened", "case.updated", "case.evidence_export_released"}},
		},
	},
	"nistcsf": {
		edition: "NIST Cybersecurity Framework 2.0",
		scope:   "These samples support selected Detect and Respond outcomes. They do not measure maturity or provide an organizational profile.",
		controls: []evidenceControl{
			{"DE.AE-02", "Adverse events identified for analysis", "event", nil},
			{"RS.MA-02", "Incident triage and validation", "case", nil},
			{"RS.AN-06", "Investigation actions and evidence handling", "audit", []string{"case.opened", "case.updated", "case.task_added", "case.task_completed", "case.closure_report_saved", "evidence.artifact_uploaded", "evidence.artifact_released", "evidence.artifact_integrity_failed", "case.evidence_export_released"}},
		},
	},
}

const eventEvidenceQuery = `SELECT e.id::text,a.created_at,a.title
	FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id)=(e.tenant,e.id)
	WHERE a.tenant=$1 AND a.created_at >= $2 AND a.created_at < $3
	AND NOT EXISTS (
		SELECT FROM omnitrix.alerts newer
		WHERE (newer.tenant,newer.event_id)=(a.tenant,a.event_id)
		AND newer.created_at < $3 AND (newer.created_at,newer.id)>(a.created_at,a.id)
	)
	ORDER BY a.created_at DESC,a.id DESC LIMIT $4`

const caseEvidenceQuery = `SELECT c.id::text,c.updated_at,a.title || ' · ' || c.status
	FROM omnitrix.cases c JOIN omnitrix.alerts a ON (c.tenant,c.alert_id)=(a.tenant,a.id)
	WHERE c.tenant=$1 AND c.updated_at >= $2 AND c.updated_at < $3
	ORDER BY c.updated_at DESC,c.id DESC LIMIT $4`

const auditEvidenceQuery = `SELECT evidence_id::text,created_at,action
	FROM omnitrix.audit WHERE tenant=$1 AND created_at >= $2 AND created_at < $3
	AND action=ANY($5::text[]) ORDER BY created_at DESC,audit.evidence_id DESC LIMIT $4`

func evidenceHref(tenant, kind, id string) string {
	return "/?" + url.Values{"tenant": {tenant}, "evidence": {kind}, "id": {id}}.Encode()
}

func readEvidenceSection(ctx context.Context, tx pgx.Tx, report complianceReport, control evidenceControl) (evidenceSection, error) {
	section := evidenceSection{Control: control.id, Title: control.title, Evidence: []evidenceRef{}}
	args := []any{report.Tenant, report.From, report.To, evidenceLimit + 1}
	query := auditEvidenceQuery
	switch control.kind {
	case "case":
		query = caseEvidenceQuery
	case "event":
		query = eventEvidenceQuery
	case "audit":
		args = append(args, control.actions)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return section, err
	}
	defer rows.Close()
	for rows.Next() {
		var ref evidenceRef
		if err := rows.Scan(&ref.ID, &ref.Time, &ref.Label); err != nil {
			return section, err
		}
		ref.Kind = control.kind
		ref.Href = evidenceHref(report.Tenant, ref.Kind, ref.ID)
		section.Evidence = append(section.Evidence, ref)
	}
	if len(section.Evidence) > evidenceLimit {
		section.Evidence = section.Evidence[:evidenceLimit]
		section.Truncated = true
	}
	return section, rows.Err()
}

func (s server) complianceReport(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Framework string    `json:"framework"`
		Days      int       `json:"days"`
		From      time.Time `json:"from"`
		To        time.Time `json:"to"`
	}
	if !readJSON(w, r, 2048, &input) {
		return
	}
	_, ok := evidenceFrameworks[input.Framework]
	now := time.Now().UTC()
	if input.Days != 0 {
		if input.Days < 1 || input.Days > 90 || !input.From.IsZero() || !input.To.IsZero() {
			problem(w, http.StatusBadRequest, "Choose a relative period or an explicit reporting window.")
			return
		}
		input.From = now.Add(-time.Duration(input.Days) * 24 * time.Hour)
	}
	if input.To.IsZero() {
		input.To = now
	}
	if !ok || input.From.IsZero() || !input.From.Before(input.To) ||
		input.To.Sub(input.From) > 90*24*time.Hour || input.To.After(now) {
		problem(w, http.StatusBadRequest, "Choose a supported framework and a past reporting window up to 90 days.")
		return
	}
	var report complianceReport
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var err error
		report, err = buildComplianceReport(ctx, tx, p.Tenant, input.Framework, input.From, input.To, now)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "compliance.report_generated", report.Framework,
			map[string]any{"from": report.From, "to": report.To, "mapping_version": report.Version})
	})
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && err != nil {
		problem(w, http.StatusServiceUnavailable, "Report generation timed out. Try a shorter reporting window.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="omnitrix-`+report.Framework+`-evidence.json"`)
	}
	reply(w, http.StatusOK, report)
}

func buildComplianceReport(ctx context.Context, tx pgx.Tx, tenant, framework string, from, to, now time.Time) (complianceReport, error) {
	mapping, ok := evidenceFrameworks[framework]
	if !ok {
		return complianceReport{}, errors.New("unsupported evidence framework")
	}
	report := complianceReport{Version: 1, Framework: framework, Tenant: tenant, From: from.UTC(), To: to.UTC(),
		Generated: now.UTC(), Edition: mapping.edition,
		Scope: "Selected operational evidence for auditor review. Case entries use the latest stored case state. This report makes no assessment of control effectiveness."}
	if mapping.scope != "" {
		report.Scope += " " + mapping.scope
	}
	for _, control := range mapping.controls {
		section, err := readEvidenceSection(ctx, tx, report, control)
		if err != nil {
			return report, err
		}
		report.Sections = append(report.Sections, section)
	}
	return report, nil
}

type complianceAuditRow struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Resource *string   `json:"resource,omitempty"`
}

func (s server) auditEvidence(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	var item complianceAuditRow
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT evidence_id::text,created_at,actor,action,resource
			FROM omnitrix.audit WHERE tenant=$1 AND evidence_id=$2`, p.Tenant, id).
			Scan(&item.ID, &item.Time, &item.Actor, &item.Action, &item.Resource)
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), "compliance.audit_read", id, map[string]string{})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, item)
}
