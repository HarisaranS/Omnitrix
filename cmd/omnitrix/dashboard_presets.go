package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type dashboardTeam struct {
	Tenant  string   `json:"tenant"`
	ID      string   `json:"id"`
	Members []string `json:"members"`
}

func (cfg *configuration) indexDashboardTeams() error {
	cfg.dashboardMemberships = make(map[string]map[string][]string)
	seen := make(map[[2]string]bool)
	for _, team := range cfg.DashboardTeams {
		key := [2]string{team.Tenant, team.ID}
		if !identifier.MatchString(team.ID) || seen[key] || len(team.Members) == 0 {
			return errors.New("invalid or duplicate dashboard team")
		}
		seen[key] = true
		members := make(map[string]bool)
		for _, subject := range team.Members {
			if cfg.bySubject[subject][team.Tenant] != "analyst" || members[subject] {
				return errors.New("dashboard teams require unique direct analyst memberships in their workspace")
			}
			members[subject] = true
			if cfg.dashboardMemberships[subject] == nil {
				cfg.dashboardMemberships[subject] = make(map[string][]string)
			}
			cfg.dashboardMemberships[subject][team.Tenant] = append(cfg.dashboardMemberships[subject][team.Tenant], team.ID)
		}
	}
	return nil
}

type dashboardPreset struct {
	Name   string                    `json:"name"`
	Layout dashboardLayoutDefinition `json:"layout"`
}

type dashboardPresetSettings struct {
	Default string            `json:"default"`
	Presets []dashboardPreset `json:"presets"`
}

type dashboardPresetCatalog struct {
	Revision int `json:"revision"`
	dashboardPresetSettings
}

func readDashboardPresets(ctx context.Context, tx pgx.Tx, tenant, team string) (dashboardPresetCatalog, error) {
	var result dashboardPresetCatalog
	err := tx.QueryRow(ctx, `SELECT revision,settings FROM omnitrix.dashboard_presets
		WHERE tenant=$1 AND team=$2`, tenant, team).Scan(&result.Revision, &result.dashboardPresetSettings)
	if errors.Is(err, pgx.ErrNoRows) {
		result.Presets = []dashboardPreset{}
		return result, nil
	}
	return result, err
}

type dashboardPresetChange struct {
	Revision *int                       `json:"revision"`
	Name     string                     `json:"name"`
	NewName  string                     `json:"new_name,omitempty"`
	Action   string                     `json:"action,omitempty"`
	Layout   *dashboardLayoutDefinition `json:"layout,omitempty"`
}

func validPresetName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 60 && !strings.ContainsFunc(name, unicode.IsControl)
}

func (change *dashboardPresetChange) validate() bool {
	change.Name = strings.TrimSpace(change.Name)
	change.NewName = strings.TrimSpace(change.NewName)
	if change.Revision == nil || *change.Revision < 0 || !validPresetName(change.Name) {
		return false
	}
	switch change.Action {
	case "":
		if change.NewName != "" {
			return false
		}
		change.Action = "set_default"
		if change.Layout != nil {
			change.Action = "save"
			return validDashboardLayout(*change.Layout)
		}
		return true
	case "rename", "duplicate":
		return change.Layout == nil && validPresetName(change.NewName)
	case "delete":
		return change.Layout == nil && change.NewName == ""
	default:
		return false
	}
}

func (catalog *dashboardPresetCatalog) apply(change dashboardPresetChange) error {
	find := func(name string) int {
		return slices.IndexFunc(catalog.Presets, func(preset dashboardPreset) bool {
			return strings.EqualFold(preset.Name, name)
		})
	}
	index := find(change.Name)
	if change.Action == "save" {
		if index >= 0 {
			catalog.Presets[index].Layout = *change.Layout
			return nil
		}
		return catalog.add(dashboardPreset{Name: change.Name, Layout: *change.Layout})
	}
	if index < 0 {
		return pgx.ErrNoRows
	}
	preset := catalog.Presets[index]
	switch change.Action {
	case "set_default":
		catalog.Default = preset.Name
	case "rename":
		if other := find(change.NewName); other >= 0 && other != index {
			return errDashboardPresetNameTaken
		}
		catalog.Presets[index].Name = change.NewName
		if catalog.Default == preset.Name {
			catalog.Default = change.NewName
		}
	case "duplicate":
		if find(change.NewName) >= 0 {
			return errDashboardPresetNameTaken
		}
		return catalog.add(dashboardPreset{Name: change.NewName, Layout: preset.Layout})
	case "delete":
		if catalog.Default == preset.Name {
			return errDashboardPresetDefault
		}
		catalog.Presets = slices.Delete(catalog.Presets, index, index+1)
	}
	return nil
}

func (catalog *dashboardPresetCatalog) add(preset dashboardPreset) error {
	if len(catalog.Presets) >= 20 {
		return errDashboardPresetLimit
	}
	catalog.Presets = append(catalog.Presets, preset)
	return nil
}

func (s server) dashboardPresets(w http.ResponseWriter, r *http.Request, p session) {
	team := r.PathValue("team")
	if !slices.Contains(p.DashboardTeams, team) {
		problem(w, http.StatusForbidden, "Dashboard team membership is required.")
		return
	}
	var input dashboardPresetChange
	if r.Method == http.MethodPut {
		if !readJSON(w, r, 4096, &input) {
			return
		}
		if !input.validate() {
			problem(w, http.StatusBadRequest, "Enter a valid preset name, revision, and operation.")
			return
		}
	}
	ctx := r.Context()
	var result dashboardPresetCatalog
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('omnitrix.dashboard_team',$1,true)", team); err != nil {
			return err
		}
		if r.Method == http.MethodPut {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))", "dashboard-presets:"+p.Tenant, team); err != nil {
				return err
			}
		}
		var err error
		result, err = readDashboardPresets(ctx, tx, p.Tenant, team)
		if err != nil || r.Method != http.MethodPut {
			return err
		}
		if *input.Revision != result.Revision {
			return errDashboardLayoutConflict
		}
		if err := result.apply(input); err != nil {
			return err
		}
		result.Revision++
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.dashboard_presets (tenant,team,revision,settings)
			VALUES ($1,$2,$3,$4) ON CONFLICT (tenant,team) DO UPDATE SET revision=excluded.revision,settings=excluded.settings`,
			p.Tenant, team, result.Revision, result.dashboardPresetSettings); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "dashboard.team_presets_changed", team, map[string]any{
			"name": input.Name, "new_name": input.NewName, "action": input.Action, "revision": result.Revision,
		})
	})
	switch {
	case errors.Is(err, errDashboardLayoutConflict):
		problem(w, http.StatusConflict, "Another team member saved changes. Refresh dashboard presets and try again.")
	case errors.Is(err, errDashboardPresetDefault):
		problem(w, http.StatusConflict, "Choose another team default before deleting this preset.")
	case errors.Is(err, errDashboardPresetNameTaken):
		problem(w, http.StatusConflict, "A preset with that name already exists.")
	case errors.Is(err, errDashboardPresetLimit):
		problem(w, http.StatusConflict, "This team already has 20 presets. Delete an unused preset or update an existing one.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, result)
	}
}

var (
	errDashboardPresetLimit     = errors.New("dashboard preset limit reached")
	errDashboardPresetNameTaken = errors.New("dashboard preset name already exists")
	errDashboardPresetDefault   = errors.New("cannot delete the default dashboard preset")
)
