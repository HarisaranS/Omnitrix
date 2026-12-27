package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/defender"
	"github.com/HarisaranS/Omnitrix/internal/threatintel"
	"github.com/jackc/pgx/v5"
)

const setupTestSource = "onboarding-test"
const managedCollectorPrefix = "omx~"

var setupSecretRef = regexp.MustCompile(`^secret://[a-zA-Z0-9][a-zA-Z0-9_./-]{0,199}$`)
var errSetupConflict = errors.New("workspace setup conflict")

func (s server) workspaceAccess(ctx context.Context, subject, tenant string, now time.Time) (session, error) {
	p := s.config.access(subject, tenant, now)
	scim := s.config.scimWorkspaces[tenant]
	manual := len(s.config.setupAdmins[tenant]) != 0
	if p.Role != "" || (!manual && scim.Tenant == "") {
		return p, nil
	}
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if scim.Tenant != "" {
			role, managed, err := readManagedSCIMRole(ctx, tx, tenant, subject, scim)
			if err != nil || managed {
				p.Role = role
				return err
			}
		}
		if !manual {
			return nil
		}
		return tx.QueryRow(ctx, "SELECT role FROM omnitrix.setup_members WHERE tenant=$1 AND subject=$2", tenant, subject).Scan(&p.Role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err == nil && p.Role != "" {
		p.Scopes = directRoleScopes(p.Role)
	}
	return p, err
}

type setupMember struct {
	Source  string `json:"source,omitempty"`
	Subject string `json:"subject"`
	Role    string `json:"role"`
	Managed bool   `json:"managed"`
}

type setupCollector struct {
	Source         string     `json:"source"`
	Provider       string     `json:"provider"`
	Reference      string     `json:"secret_ref,omitempty"`
	DefenderTenant string     `json:"defender_tenant_id,omitempty"`
	StaleMinutes   int        `json:"stale_after_minutes"`
	Active         bool       `json:"active"`
	Managed        bool       `json:"managed"`
	PollState      string     `json:"poll_state,omitempty"`
	PollError      string     `json:"poll_error,omitempty"`
	PollAt         *time.Time `json:"poll_at,omitempty"`
	FirstEventID   *string    `json:"first_event_id,omitempty"`
	FirstEventAt   *time.Time `json:"first_event_at,omitempty"`
	FirstAlertID   *string    `json:"first_event_alert_id,omitempty"`
	RecentAlertID  *string    `json:"recent_alert_id,omitempty"`
}

type setupTest struct {
	EventID string  `json:"event_id"`
	AlertID *string `json:"alert_id,omitempty"`
	Pending bool    `json:"pending"`
}

func (s server) getTenantSetup(w http.ResponseWriter, r *http.Request, p session) {
	query := r.URL.Query()
	view, testID := query.Get("view"), query.Get("test")
	if !slices.Contains([]string{"", "team", "test"}, view) || (view == "team" && testID != "") {
		problem(w, http.StatusBadRequest, "Invalid workspace setup view.")
		return
	}
	if testID != "" && !uuidPattern.MatchString(testID) {
		problem(w, http.StatusBadRequest, "Invalid pipeline test ID.")
		return
	}
	result := struct {
		Team       []setupMember    `json:"team"`
		Connectors []setupCollector `json:"connectors"`
		Test       *setupTest       `json:"test,omitempty"`
	}{Team: []setupMember{}, Connectors: []setupCollector{}}
	if view != "test" {
		for _, member := range s.config.Memberships {
			if member.Tenant == p.Tenant {
				role := member.Role
				if member.TenantAdmin {
					role = "administrator"
				}
				result.Team = append(result.Team, setupMember{Subject: member.Subject, Role: role})
			}
		}
	}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if view != "test" {
			rows, err := tx.Query(ctx, "SELECT subject,role FROM omnitrix.setup_members WHERE tenant=$1 ORDER BY subject", p.Tenant)
			if err != nil {
				return err
			}
			for rows.Next() {
				member := setupMember{Managed: true}
				if err := rows.Scan(&member.Subject, &member.Role); err != nil {
					rows.Close()
					return err
				}
				result.Team = append(result.Team, member)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if scim := s.config.scimWorkspaces[p.Tenant]; scim.Tenant != "" {
				records, err := tx.Query(ctx, "SELECT subject,role_value,active FROM omnitrix.scim_users WHERE tenant=$1 ORDER BY subject LIMIT 250", p.Tenant)
				if err != nil {
					return err
				}
				defer records.Close()
				for records.Next() {
					member := setupMember{Source: "scim"}
					var roleValue string
					var active bool
					if err := records.Scan(&member.Subject, &roleValue, &active); err != nil {
						return err
					}
					member.Role = scim.role(roleValue)
					if !active {
						member.Role = "inactive"
					} else if member.Role == "" {
						member.Role = "unmapped"
					}
					result.Team = append(result.Team, member)
				}
				if err := records.Err(); err != nil {
					return err
				}
			}
		}
		if view == "team" {
			return nil
		}
		if view == "" {
			connectors, err := s.setupConnectorInventory(ctx, tx, p.Tenant, "", true)
			if err != nil {
				return err
			}
			result.Connectors = connectors
		}
		var test setupTest
		err := tx.QueryRow(ctx, `SELECT e.id::text,
			(SELECT a.id::text FROM omnitrix.alerts a WHERE a.tenant=e.tenant AND a.event_id=e.id ORDER BY a.created_at,a.id LIMIT 1),
			e.processed_at IS NULL FROM omnitrix.events e WHERE e.tenant=$1 AND e.source=$2
			AND (nullif($3,'') IS NULL OR e.id=nullif($3,'')::uuid)
			ORDER BY e.received_at DESC,e.id DESC LIMIT 1`, p.Tenant, setupTestSource, testID).Scan(&test.EventID, &test.AlertID, &test.Pending)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			result.Test = &test
		}
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func (s server) getSetupConnectors(w http.ResponseWriter, r *http.Request, p session) {
	source := r.URL.Query().Get("source")
	if source != "" && !identifier.MatchString(source) {
		problem(w, http.StatusBadRequest, "Choose a valid connector source.")
		return
	}
	ctx := r.Context()
	var items []setupCollector
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		items, err = s.setupConnectorInventory(ctx, tx, p.Tenant, source, source != "")
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, struct {
		Connectors []setupCollector `json:"connectors"`
	}{items})
}

func (s server) setupConnectorInventory(ctx context.Context, tx pgx.Tx, tenant, source string, verify bool) ([]setupCollector, error) {
	items := []setupCollector{}
	for _, policy := range s.config.sources[tenant] {
		if source == "" || source == policy.Source {
			provider := policy.providerLabel()
			if verify && source == "" {
				provider = "deployment"
			}
			var defenderTenant string
			if verify {
				defenderTenant = policy.DefenderTenant
			}
			items = append(items, setupCollector{Source: policy.Source, Provider: provider,
				StaleMinutes: policy.StaleMinutes, Active: true, DefenderTenant: defenderTenant})
		}
	}
	rows, err := tx.Query(ctx, `SELECT source,provider,CASE WHEN $3 THEN secret_ref ELSE '' END,stale_minutes,credential_digest IS NOT NULL,
		CASE WHEN $3 THEN coalesce(defender_tenant_id,'') ELSE '' END
		FROM omnitrix.setup_collectors WHERE tenant=$1 AND ($2='' OR source=$2) ORDER BY source`, tenant, source, verify)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		item := setupCollector{Managed: true}
		if err := rows.Scan(&item.Source, &item.Provider, &item.Reference, &item.StaleMinutes, &item.Active, &item.DefenderTenant); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !verify || len(items) == 0 {
		return items, nil
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.Source
	}
	rows, err = tx.Query(ctx, `SELECT s.ordinality, coalesce(h.state,''), coalesce(h.error_code,''), h.reported_at,
		e.id::text,e.received_at,
		(SELECT a.id::text FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=e.id ORDER BY a.created_at,a.id LIMIT 1), recent.alert_id
		FROM unnest($2::text[]) WITH ORDINALITY s(source,ordinality)
		LEFT JOIN omnitrix.collector_health h ON h.tenant=$1 AND h.source=s.source
		LEFT JOIN LATERAL (
			SELECT candidate.id,candidate.received_at FROM omnitrix.events candidate
			WHERE candidate.tenant=$1 AND candidate.source=s.source
			ORDER BY candidate.received_at,candidate.id LIMIT 1
		) e ON true
		LEFT JOIN LATERAL (
			SELECT detection.id::text AS alert_id FROM (
				SELECT candidate.id,candidate.received_at FROM omnitrix.events candidate
				WHERE candidate.tenant=$1 AND candidate.source=s.source
				ORDER BY candidate.received_at DESC,candidate.id DESC LIMIT 100
			) candidate JOIN LATERAL (
				SELECT a.id FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=candidate.id
				ORDER BY a.created_at DESC,a.id DESC LIMIT 1
			) detection ON true
			ORDER BY candidate.received_at DESC,candidate.id DESC LIMIT 1
		) recent ON true`, tenant, names)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var index int
		var status setupCollector
		if err := rows.Scan(&index, &status.PollState, &status.PollError, &status.PollAt,
			&status.FirstEventID, &status.FirstEventAt, &status.FirstAlertID, &status.RecentAlertID); err != nil {
			rows.Close()
			return nil, err
		}
		item := &items[index-1]
		item.PollState, item.PollError, item.PollAt = status.PollState, status.PollError, status.PollAt
		item.FirstEventID, item.FirstEventAt, item.FirstAlertID = status.FirstEventID, status.FirstEventAt, status.FirstAlertID
		item.RecentAlertID = status.RecentAlertID
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func lockSetup(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,14))", tenant)
	return err
}

func setupError(w http.ResponseWriter, err error) {
	if errors.Is(err, errSetupConflict) {
		problem(w, http.StatusConflict, "The requested change conflicts with workspace configuration or limits.")
		return
	}
	dbError(w, err)
}

func (s server) updateSetupMember(w http.ResponseWriter, r *http.Request, p session) {
	var in setupMember
	if !readJSON(w, r, 2048, &in) {
		return
	}
	if !validSubject(in.Subject) || strings.TrimSpace(in.Subject) != in.Subject ||
		(in.Role != "analyst" && in.Role != "viewer" && in.Role != "remove") {
		problem(w, http.StatusBadRequest, "Use an identity provider subject and choose Analyst, Viewer, or Remove.")
		return
	}
	if s.config.bySubject[in.Subject][p.Tenant] != "" || s.config.delegated[in.Subject][p.Tenant].Tenant != "" {
		setupError(w, errSetupConflict)
		return
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		var managedBySCIM bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.scim_users WHERE tenant=$1 AND subject=$2)",
			p.Tenant, in.Subject).Scan(&managedBySCIM); err != nil {
			return err
		}
		if managedBySCIM {
			return errSetupConflict
		}
		if in.Role == "remove" {
			tag, err := tx.Exec(ctx, "DELETE FROM omnitrix.setup_members WHERE tenant=$1 AND subject=$2", p.Tenant, in.Subject)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
		} else {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT count(*)<250 OR coalesce(bool_or(subject=$2),false)
				FROM omnitrix.setup_members WHERE tenant=$1`, p.Tenant, in.Subject).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return errSetupConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.setup_members(tenant,subject,role) VALUES($1,$2,$3)
				ON CONFLICT (tenant,subject) DO UPDATE SET role=excluded.role`, p.Tenant, in.Subject, in.Role); err != nil {
				return err
			}
		}
		return auditRead(ctx, tx, p, "setup.team_changed", "", map[string]string{"subject": in.Subject, "role": in.Role})
	})
	if err != nil {
		setupError(w, err)
		return
	}
	reply(w, http.StatusOK, struct{}{})
}

func (s server) saveSetupCollector(w http.ResponseWriter, r *http.Request, p session) {
	var in struct {
		Action         string `json:"action"`
		Source         string `json:"source"`
		Provider       string `json:"provider"`
		Reference      string `json:"secret_ref"`
		DefenderTenant string `json:"defender_tenant_id"`
		StaleMinutes   int    `json:"stale_after_minutes"`
	}
	if !readJSON(w, r, 2048, &in) {
		return
	}
	if !identifier.MatchString(in.Source) || in.Source == setupTestSource ||
		slices.ContainsFunc(s.config.sources[p.Tenant], func(src sourcePolicy) bool { return src.Source == in.Source }) {
		problem(w, http.StatusBadRequest, "Choose an unused managed source name.")
		return
	}
	switch in.Action {
	case "register", "update":
		if !setupSecretRef.MatchString(in.Reference) || in.StaleMinutes < 1 || in.StaleMinutes > 10080 ||
			(in.Action == "register" && in.Provider != "webhook" && in.Provider != "entra" && in.Provider != "cloudtrail" && in.Provider != "defender" && in.Provider != "misp") {
			problem(w, http.StatusBadRequest, "Choose a connector type, a secret:// reference and a freshness threshold of 1 to 10080 minutes.")
			return
		}
	case "rotate", "revoke":
	default:
		problem(w, http.StatusBadRequest, "Invalid connector action.")
		return
	}
	if (in.Action != "register" && (in.Provider != "" || in.DefenderTenant != "")) ||
		((in.Action == "rotate" || in.Action == "revoke") && (in.Reference != "" || in.StaleMinutes != 0)) {
		problem(w, http.StatusBadRequest, "Send only the settings used by this connector action.")
		return
	}
	if in.Action == "register" && ((in.Provider == "defender" && !defender.TenantID.MatchString(in.DefenderTenant)) ||
		(in.Provider != "defender" && in.DefenderTenant != "")) {
		problem(w, http.StatusBadRequest, "Defender collectors require a Microsoft Entra tenant ID.")
		return
	}
	if in.Action == "register" && in.Provider == "misp" && len(in.Source) > 123 {
		problem(w, http.StatusBadRequest, "MISP source names may contain up to 123 characters.")
		return
	}
	var token string
	var digest []byte
	if in.Action == "register" || in.Action == "rotate" {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			dbError(w, err)
			return
		}
		token = managedCollectorPrefix + p.Tenant + "~" + base64.RawURLEncoding.EncodeToString(random[:])
		sum := sha256.Sum256([]byte(token))
		digest = sum[:]
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		var found bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.setup_collectors WHERE tenant=$1 AND source=$2)", p.Tenant, in.Source).Scan(&found); err != nil {
			return err
		}
		if in.Action == "register" {
			var count int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM omnitrix.setup_collectors WHERE tenant=$1", p.Tenant).Scan(&count); err != nil {
				return err
			}
			if found || count >= 64 {
				return errSetupConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.setup_collectors(tenant,source,provider,secret_ref,stale_minutes,credential_digest,defender_tenant_id)
				VALUES($1,$2,$3,$4,$5,$6,nullif($7,''))`, p.Tenant, in.Source, in.Provider, in.Reference, in.StaleMinutes, digest, strings.ToLower(in.DefenderTenant)); err != nil {
				return err
			}
		} else {
			if !found {
				return pgx.ErrNoRows
			}
			if in.Action == "update" {
				if _, err := tx.Exec(ctx, `UPDATE omnitrix.setup_collectors SET secret_ref=$3,stale_minutes=$4 WHERE tenant=$1 AND source=$2`,
					p.Tenant, in.Source, in.Reference, in.StaleMinutes); err != nil {
					return err
				}
			} else if _, err := tx.Exec(ctx, `UPDATE omnitrix.setup_collectors SET credential_digest=$3 WHERE tenant=$1 AND source=$2`,
				p.Tenant, in.Source, digest); err != nil {
				return err
			}
		}
		if in.Action == "revoke" {
			if _, err := tx.Exec(ctx, `UPDATE omnitrix.threat_indicators SET active=false
				WHERE tenant=$1 AND feed=$3 || $2 AND active AND EXISTS (
					SELECT FROM omnitrix.setup_collectors WHERE tenant=$1 AND source=$2 AND provider='misp')`,
				p.Tenant, in.Source, threatintel.MISPFeedPrefix); err != nil {
				return err
			}
		}
		return auditRead(ctx, tx, p, "setup.connector_"+in.Action, in.Source, map[string]string{})
	})
	if err != nil {
		setupError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, struct {
		Token string `json:"token,omitempty"`
	}{token})
}

func (s server) managedCredential(ctx context.Context, token string) (collector, error) {
	raw, ok := strings.CutPrefix(token, managedCollectorPrefix)
	tenant, secret, found := strings.Cut(raw, "~")
	if !ok || !found || len(secret) != 43 || len(s.config.setupAdmins[tenant]) == 0 {
		return collector{}, pgx.ErrNoRows
	}
	sum := sha256.Sum256([]byte(token))
	c := collector{Tenant: tenant}
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT source,stale_minutes,coalesce(defender_tenant_id,''),provider FROM omnitrix.setup_collectors WHERE tenant=$1 AND credential_digest=$2",
			tenant, sum[:]).Scan(&c.Source, &c.StaleMinutes, &c.DefenderTenant, &c.Provider)
	})
	// Deployment configuration takes precedence if the operator later provisions the same source.
	if err == nil && slices.ContainsFunc(s.config.sources[tenant], func(src sourcePolicy) bool { return src.Source == c.Source }) {
		return collector{}, pgx.ErrNoRows
	}
	return c, err
}

func (s server) sendSetupTest(w http.ResponseWriter, r *http.Request, p session) {
	var in struct{}
	if !readJSON(w, r, 256, &in) {
		return
	}
	now := time.Now().UTC().Truncate(time.Minute)
	// Identical requests in a minute are safely deduplicated by ordinary intake.
	id := fmt.Sprintf("setup-%d", now.Unix())
	record, err := json.Marshal(map[string]any{"id": id, "event": map[string]any{
		"schema_version": "1.3.0", "time": now.UnixMilli(), "class_uid": 3002, "activity_id": 1, "status_id": 2,
		"actor": "omnitrix-onboarding", "message": "Omnitrix onboarding test",
	}})
	if err != nil {
		dbError(w, err)
		return
	}
	results, err := s.db.ingest(r.Context(), collector{Tenant: p.Tenant, Source: setupTestSource}, []json.RawMessage{record})
	if errors.Is(err, errBacklog) {
		w.Header().Set("Retry-After", "5")
		problem(w, http.StatusServiceUnavailable, "Tenant backlog is full. Retry the test.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if results[0].Status != "accepted" && results[0].Status != "duplicate" {
		problem(w, http.StatusConflict, "The test event was not accepted ("+results[0].Status+"). Check ingestion in Operations.")
		return
	}
	var eventID string
	ctx := r.Context()
	err = s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM omnitrix.events WHERE tenant=$1 AND source=$2 AND source_event_id=$3`,
			p.Tenant, setupTestSource, id).Scan(&eventID)
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusAccepted, struct {
		intakeResult
		EventID string `json:"event_id"`
	}{results[0], eventID})
}
