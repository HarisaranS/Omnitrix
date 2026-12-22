package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type caseSLAPolicy struct {
	Tenant     string         `json:"tenant"`
	Minutes    map[string]int `json:"minutes_by_severity"`
	Recipients []string       `json:"escalation_recipients,omitempty"`
}

func (cfg *configuration) indexCasePolicies(tenants map[string]bool) error {
	cfg.casePolicies = make(map[string]caseSLAPolicy)
	cfg.caseAnalysts = make(map[string][]string)
	for subject, memberships := range cfg.bySubject {
		for tenant, role := range memberships {
			if role == "analyst" {
				cfg.caseAnalysts[tenant] = append(cfg.caseAnalysts[tenant], subject)
			}
		}
	}
	for _, analysts := range cfg.caseAnalysts {
		slices.Sort(analysts)
	}
	for _, policy := range cfg.CaseSLAs {
		if !tenants[policy.Tenant] || cfg.casePolicies[policy.Tenant].Tenant != "" || len(policy.Recipients) > 32 {
			return errors.New("invalid or duplicate case SLA policy")
		}
		for severity, minutes := range policy.Minutes {
			switch severity {
			case "critical", "high", "medium", "low":
			default:
				return errors.New("invalid case SLA severity")
			}
			if minutes < 1 || minutes > 43200 {
				return errors.New("case SLA must be between 1 and 43200 minutes")
			}
		}
		seen := map[string]bool{}
		for _, recipient := range policy.Recipients {
			if cfg.bySubject[recipient][policy.Tenant] != "analyst" || seen[recipient] {
				return errors.New("escalation recipients must be unique direct analysts in the tenant")
			}
			seen[recipient] = true
		}
		cfg.casePolicies[policy.Tenant] = policy
	}
	return nil
}

func (cfg configuration) caseMinutes(tenant string) map[string]int {
	minutes := map[string]int{"critical": 60, "high": 240, "medium": 1440, "low": 4320}
	for severity, value := range cfg.casePolicies[tenant].Minutes {
		minutes[severity] = value
	}
	return minutes
}

func (s server) caseAssignees(w http.ResponseWriter, r *http.Request, p session) {
	prefix := r.URL.Query().Get("q")
	if len(prefix) > 255 || (prefix != "" && !validSubject(prefix)) {
		problem(w, http.StatusBadRequest, "Invalid analyst prefix.")
		return
	}
	analysts := s.config.caseAnalysts[p.Tenant]
	if len(s.config.setupAdmins[p.Tenant]) > 0 || s.config.scimWorkspaces[p.Tenant].Tenant != "" {
		err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
			var err error
			analysts, err = s.currentCaseAnalysts(r.Context(), tx, p.Tenant)
			return err
		})
		if err != nil {
			dbError(w, err)
			return
		}
	}
	start := sort.SearchStrings(analysts, prefix)
	end := start
	for end < len(analysts) && end-start < pageSize && strings.HasPrefix(analysts[end], prefix) {
		end++
	}
	reply(w, http.StatusOK, struct {
		Items     []string `json:"items"`
		Truncated bool     `json:"truncated"`
	}{append([]string{}, analysts[start:end]...), end < len(analysts) && strings.HasPrefix(analysts[end], prefix)})
}

type assignmentEntry struct {
	Revision      int       `json:"revision"`
	Actor         string    `json:"actor"`
	PreviousOwner *string   `json:"previous_owner,omitempty"`
	NewOwner      *string   `json:"new_owner,omitempty"`
	Note          string    `json:"note"`
	CreatedAt     time.Time `json:"created_at"`
}

func (s server) caseAssignmentHistory(w http.ResponseWriter, r *http.Request, p session) {
	var before int64
	if raw := r.URL.Query().Get("before"); raw != "" {
		var err error
		before, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || before < 1 {
			problem(w, http.StatusBadRequest, "Invalid assignment cursor.")
			return
		}
	}
	result := struct {
		Items []assignmentEntry `json:"items"`
		Next  int               `json:"next,omitempty"`
	}{Items: []assignmentEntry{}}
	id, ctx := r.PathValue("id"), r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var exists int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.cases WHERE tenant=$1 AND id=$2", p.Tenant, id).Scan(&exists); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT revision,actor,previous_owner,new_owner,note,created_at
			FROM omnitrix.case_assignments WHERE tenant=$1 AND case_id=$2 AND ($3::int=0 OR revision<$3)
			ORDER BY revision DESC LIMIT $4`, p.Tenant, id, before, pageSize+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (assignmentEntry, error) {
			var a assignmentEntry
			err := row.Scan(&a.Revision, &a.Actor, &a.PreviousOwner, &a.NewOwner, &a.Note, &a.CreatedAt)
			return a, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > pageSize {
		result.Items = result.Items[:pageSize]
		result.Next = result.Items[pageSize-1].Revision
	}
	reply(w, http.StatusOK, result)
}

var (
	errInvalidAssignee = errors.New("invalid workspace assignee")
	errCaseInactive    = errors.New("case is inactive")
	errHandoffNote     = errors.New("handoff note required")
	errSameAssignee    = errors.New("case already has this assignee")
)

func (s server) assignCase(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Assignee *string `json:"assignee"`
		Note     string  `json:"note"`
		Revision int     `json:"revision"`
	}
	if !readJSON(w, r, 8192, &input) {
		return
	}
	input.Note = strings.TrimSpace(input.Note)
	if input.Revision < 1 || input.Revision >= 2147483647 ||
		(input.Assignee == nil || (*input.Assignee != "" && !validSubject(*input.Assignee))) ||
		utf8.RuneCountInString(input.Note) > 1000 || strings.ContainsRune(input.Note, 0) {
		problem(w, http.StatusBadRequest, "Use a current revision, a direct analyst from this workspace or no assignee, and a note of up to 1000 characters.")
		return
	}

	if *input.Assignee == "" {
		input.Assignee = nil
	}
	id, ctx := r.PathValue("id"), r.Context()
	var item caseRow
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if input.Assignee != nil && s.config.bySubject[*input.Assignee][p.Tenant] != "analyst" {
			members, err := s.currentCaseAnalysts(ctx, tx, p.Tenant)
			if err != nil {
				return err
			}
			if !slices.Contains(members, *input.Assignee) {
				return errInvalidAssignee
			}
		}
		var owner *string
		var status string
		var revision int
		err := tx.QueryRow(ctx, `SELECT assigned_to,status,revision FROM omnitrix.cases
			WHERE tenant=$1 AND id=$2 FOR UPDATE`, p.Tenant, id).Scan(&owner, &status, &revision)
		if err != nil {
			return err
		}
		if revision != input.Revision {
			return errRevision
		}
		if status != "open" && status != "investigating" {
			return errCaseInactive
		}
		if (owner == nil && input.Assignee == nil) || (owner != nil && input.Assignee != nil && *owner == *input.Assignee) {
			return errSameAssignee
		}
		if owner != nil && input.Note == "" {
			return errHandoffNote
		}
		_, err = tx.Exec(ctx, `UPDATE omnitrix.cases SET assigned_to=$3,revision=revision+1,updated_at=clock_timestamp()
			WHERE tenant=$1 AND id=$2`, p.Tenant, id, input.Assignee)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO omnitrix.case_assignments (tenant,case_id,revision,actor,previous_owner,new_owner,note)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, p.Tenant, id, revision+1, p.actor(), owner, input.Assignee, input.Note)
		if err != nil {
			return err
		}
		action, kind := "case.assigned", "assigned"
		if owner != nil {
			action, kind = "case.handed_off", "handoff"
		}
		if input.Assignee == nil {
			action = "case.unassigned"
		} else {
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_notifications (tenant,recipient,case_id,kind)
				VALUES ($1,$2,$3,$4)`, p.Tenant, *input.Assignee, id, kind); err != nil {
				return err
			}
		}
		item, err = scanCase(tx.QueryRow(ctx, caseSelect+" WHERE c.tenant=$1 AND c.id=$2", p.Tenant, id))
		if err != nil {
			return err
		}
		return audit(ctx, tx, p.Tenant, p.actor(), action, id, map[string]any{
			"previous_owner": owner, "new_owner": input.Assignee, "revision": item.Revision,
			"notification_created": input.Assignee != nil,
		})
	})
	switch {
	case errors.Is(err, errRevision):
		problem(w, http.StatusConflict, "This case changed. Reload it before saving.")
	case errors.Is(err, errCaseInactive):
		problem(w, http.StatusConflict, "Reopen this case before changing its assignment.")
	case errors.Is(err, errSameAssignee):
		problem(w, http.StatusConflict, "Choose a different assignee.")
	case errors.Is(err, errInvalidAssignee):
		problem(w, http.StatusBadRequest, "Choose a direct analyst from this workspace.")
	case errors.Is(err, errHandoffNote):
		problem(w, http.StatusBadRequest, "Add a handoff note before changing the case owner.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, item)
	}
}

func (s server) currentCaseAnalysts(ctx context.Context, tx pgx.Tx, tenant string) ([]string, error) {
	analysts := s.config.caseAnalysts[tenant]
	manual := len(s.config.setupAdmins[tenant]) != 0
	scim := s.config.scimWorkspaces[tenant]
	if !manual && scim.Tenant == "" {
		return analysts, nil
	}
	scimAnalystRoles := []string{}
	if scim.DefaultRole == "analyst" {
		scimAnalystRoles = append(scimAnalystRoles, "")
	}
	for value, role := range scim.RoleMapping {
		if role == "analyst" {
			scimAnalystRoles = append(scimAnalystRoles, value)
		}
	}
	rows, err := tx.Query(ctx, `SELECT subject FROM omnitrix.setup_members WHERE tenant=$1 AND $2 AND role='analyst'
		UNION SELECT subject FROM omnitrix.scim_users WHERE tenant=$1 AND active AND role_value=ANY($3::text[])`,
		tenant, manual, scimAnalystRoles)
	if err != nil {
		return nil, err
	}
	managed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	combined := slices.Clone(analysts)
	for _, subject := range managed {
		if s.config.bySubject[subject][tenant] == "" && s.config.delegated[subject][tenant].Tenant == "" {
			combined = append(combined, subject)
		}
	}
	slices.Sort(combined)
	return combined, nil
}
