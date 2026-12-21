package main

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"
)

type dashboardWidget struct {
	ID      string `json:"id"`
	Width   string `json:"width"`
	Visible bool   `json:"visible"`
}

type dashboardLayoutDefinition struct {
	DefaultRange string            `json:"default_range"`
	Widgets      []dashboardWidget `json:"widgets"`
}

type dashboardLayout struct {
	Revision int `json:"revision"`
	dashboardLayoutDefinition
}

func defaultDashboardLayout() dashboardLayoutDefinition {
	return dashboardLayoutDefinition{DefaultRange: "24h", Widgets: []dashboardWidget{
		{ID: "ingestion", Width: "half", Visible: true},
		{ID: "detection", Width: "half", Visible: true},
		{ID: "rule-activity", Width: "full", Visible: true},
		{ID: "attack-coverage", Width: "full", Visible: true},
		{ID: "bucket-details", Width: "full", Visible: true},
	}}
}

func validDashboardLayout(layout dashboardLayoutDefinition) bool {
	catalog := defaultDashboardLayout().Widgets
	if len(layout.Widgets) != len(catalog) || (layout.DefaultRange != "24h" && layout.DefaultRange != "7d") {
		return false
	}
	seen := make(map[string]bool, len(catalog))
	visible := false
	for _, widget := range layout.Widgets {
		if (widget.Width != "half" && widget.Width != "full") || seen[widget.ID] ||
			!slices.ContainsFunc(catalog, func(entry dashboardWidget) bool { return entry.ID == widget.ID }) {
			return false
		}
		seen[widget.ID] = true
		visible = visible || widget.Visible
	}
	return visible
}

func readDashboardLayout(ctx context.Context, tx pgx.Tx, tenant string) (dashboardLayout, error) {
	var layout dashboardLayout
	err := tx.QueryRow(ctx, `SELECT revision,default_range,widgets FROM omnitrix.dashboard_layouts WHERE tenant=$1`, tenant).
		Scan(&layout.Revision, &layout.DefaultRange, &layout.Widgets)
	if errors.Is(err, pgx.ErrNoRows) {
		return dashboardLayout{dashboardLayoutDefinition: defaultDashboardLayout()}, nil
	}
	return layout, err
}

var errDashboardLayoutConflict = errors.New("dashboard layout changed")

func (s server) saveDashboardLayout(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Revision *int                       `json:"revision"`
		Layout   *dashboardLayoutDefinition `json:"layout"`
		Reset    bool                       `json:"reset"`
	}
	if !readJSON(w, r, 4096, &input) {
		return
	}
	if input.Revision == nil || *input.Revision < 0 || (input.Layout == nil) != input.Reset {
		problem(w, http.StatusBadRequest, "Provide the saved layout revision and either widget settings or a reset.")
		return
	}
	next := defaultDashboardLayout()
	if input.Layout != nil {
		next = *input.Layout
	}
	if !validDashboardLayout(next) {
		problem(w, http.StatusBadRequest, "Choose a valid period and configure each widget once, with at least one visible widget.")
		return
	}
	ctx := r.Context()
	var result dashboardLayout
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// The advisory lock also covers the first save, when no layout row exists.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('omnitrix.dashboard:' || $1, 0))", p.Tenant); err != nil {
			return err
		}
		before, err := readDashboardLayout(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		if before.Revision != *input.Revision {
			return errDashboardLayoutConflict
		}
		if before.DefaultRange == next.DefaultRange && slices.Equal(before.Widgets, next.Widgets) {
			result = before
			return nil
		}
		result = dashboardLayout{Revision: before.Revision + 1, dashboardLayoutDefinition: next}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.dashboard_layouts (tenant,revision,default_range,widgets)
			VALUES ($1,$2,$3,$4) ON CONFLICT (tenant) DO UPDATE SET
			revision=excluded.revision,default_range=excluded.default_range,widgets=excluded.widgets,updated_at=statement_timestamp()`,
			p.Tenant, result.Revision, result.DefaultRange, result.Widgets); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "setup.dashboard_layout_changed", p.Tenant, map[string]dashboardLayout{"before": before, "after": result})
	})
	if errors.Is(err, errDashboardLayoutConflict) {
		problem(w, http.StatusConflict, "Another administrator saved this dashboard. Reload the saved layout before editing again.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}
