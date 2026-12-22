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

func (s server) dashboardPresets(w http.ResponseWriter, r *http.Request, p session) {
	team := r.PathValue("team")
	if !slices.Contains(p.DashboardTeams, team) {
		problem(w, http.StatusForbidden, "Dashboard team membership is required.")
		return
	}
	var input struct {
		Revision int                        `json:"revision"`
		Name     string                     `json:"name"`
		Layout   *dashboardLayoutDefinition `json:"layout"`
	}
	if r.Method == http.MethodPut {
		if !readJSON(w, r, 4096, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if input.Name == "" || utf8.RuneCountInString(input.Name) > 60 || strings.ContainsFunc(input.Name, unicode.IsControl) ||
			input.Revision < 0 || (input.Layout != nil && !validDashboardLayout(*input.Layout)) {
			problem(w, http.StatusBadRequest, "Enter a valid preset name, revision, and layout.")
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
		if input.Revision != result.Revision {
			return errDashboardLayoutConflict
		}
		index := slices.IndexFunc(result.Presets, func(preset dashboardPreset) bool {
			return strings.EqualFold(preset.Name, input.Name)
		})
		if input.Layout == nil {
			if index < 0 {
				return pgx.ErrNoRows
			}
			result.Default = result.Presets[index].Name
		} else if index >= 0 {
			result.Presets[index].Layout = *input.Layout
		} else {
			if len(result.Presets) >= 20 {
				return errDashboardPresetLimit
			}
			result.Presets = append(result.Presets, dashboardPreset{Name: input.Name, Layout: *input.Layout})
		}
		result.Revision++
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.dashboard_presets (tenant,team,revision,settings)
			VALUES ($1,$2,$3,$4) ON CONFLICT (tenant,team) DO UPDATE SET revision=excluded.revision,settings=excluded.settings`,
			p.Tenant, team, result.Revision, result.dashboardPresetSettings); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "dashboard.team_presets_changed", team, map[string]any{
			"name": input.Name, "set_default": input.Layout == nil, "revision": result.Revision,
		})
	})
	switch {
	case errors.Is(err, errDashboardLayoutConflict):
		problem(w, http.StatusConflict, "Another team member saved changes. Refresh dashboard presets and try again.")
	case errors.Is(err, errDashboardPresetLimit):
		problem(w, http.StatusConflict, "This team already has 20 presets. Save changes to an existing preset.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, result)
	}
}

var errDashboardPresetLimit = errors.New("dashboard preset limit reached")
