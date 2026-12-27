package main

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

type assetInput struct {
	Hostname    string `json:"hostname"`
	IP          string `json:"ip"`
	Owner       string `json:"owner"`
	Criticality string `json:"criticality"`
	Revision    int    `json:"revision,omitempty"`
}

type assetRow struct {
	assetInput
	ID        string    `json:"id"`
	UpdatedAt time.Time `json:"updated_at"`
}

const assetFields = "id::text, hostname, coalesce(host(ip),''), owner_name, criticality, revision, updated_at"

func scanAsset(row pgx.Row) (assetRow, error) {
	var a assetRow
	err := row.Scan(&a.ID, &a.Hostname, &a.IP, &a.Owner, &a.Criticality, &a.Revision, &a.UpdatedAt)
	return a, err
}

func (s server) listAssets(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	term, ok := queueSearch(w, r)
	if !ok {
		return
	}
	level := r.URL.Query().Get("criticality")
	if !slices.Contains([]string{"", "critical", "high", "medium", "low"}, level) {
		problem(w, http.StatusBadRequest, "Invalid asset criticality.")
		return
	}
	var ip any
	if addr, err := netip.ParseAddr(term); err == nil && addr.Zone() == "" {
		ip = addr.String()
	}
	result := page[assetRow]{Items: []assetRow{}}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if term != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT `+assetFields+` FROM omnitrix.assets
			WHERE tenant=$1 AND (nullif($2,'') IS NULL OR id>nullif($2,'')::uuid)
			AND ($4='' OR criticality=$4)
			AND ($5='' OR strpos(lower(hostname),lower($5))>0
				OR strpos(lower(owner_name),lower($5))>0 OR ip=$6::inet)
			ORDER BY id LIMIT $3`, p.Tenant, after, limit+1, level, term, ip)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (assetRow, error) {
			return scanAsset(row)
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.Next = result.Items[limit-1].ID
	}
	reply(w, http.StatusOK, result)
}

var errManagedHost = errors.New("already managed hostname")
var errAssetRevision = errors.New("asset revision conflict")

func (s server) saveAsset(w http.ResponseWriter, r *http.Request, p session) {
	var input assetInput
	if !readJSON(w, r, 2048, &input) {
		return
	}
	input.Hostname = strings.TrimSpace(input.Hostname)
	input.Owner = strings.TrimSpace(input.Owner)
	input.IP = strings.TrimSpace(input.IP)
	id := r.PathValue("id")
	event := r.PathValue("event")
	requested := r.URL.Query().Get("device")
	if (event != "" && !uuidPattern.MatchString(event)) || (requested != "" && (event == "" || !uuidPattern.MatchString(requested))) {
		problem(w, http.StatusBadRequest, "Invalid discovery event.")
		return
	}
	var ip any
	if input.IP != "" {
		addr, err := netip.ParseAddr(input.IP)
		if err != nil || addr.Zone() != "" {
			problem(w, http.StatusBadRequest, "Enter a valid IPv4 or IPv6 address.")
			return
		}
		ip = addr
	}
	if input.Hostname == "" || len(input.Hostname) > 253 || strings.ContainsFunc(input.Hostname, unicode.IsControl) ||
		input.Owner == "" || len(input.Owner) > 160 || strings.ContainsFunc(input.Owner, unicode.IsControl) ||
		(input.Criticality != "low" && input.Criticality != "medium" && input.Criticality != "high" && input.Criticality != "critical") ||
		(id != "" && (input.Revision < 1 || input.Revision >= 2147483647)) || (id == "" && input.Revision != 0) {
		problem(w, http.StatusBadRequest, "Check the hostname, owner, criticality, and revision.")
		return
	}
	ctx := r.Context()
	var saved assetRow
	status := http.StatusCreated
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		action := "asset.created"
		var before assetRow
		var err error
		var device string
		if event != "" {
			// Legacy event-only requests must identify exactly one observed device.
			rows, err := tx.Query(ctx, `SELECT id::text, asset_id IS NOT NULL, latest_event::text
				FROM omnitrix.devices WHERE tenant=$1 AND
				((nullif($2,'') IS NOT NULL AND id=nullif($2,'')::uuid) OR ($2='' AND latest_event=$3))
				AND (hostname=$4 OR hostname='') ORDER BY id LIMIT 2 FOR UPDATE`,
				p.Tenant, requested, event, input.Hostname)
			if err != nil {
				return err
			}
			type match struct {
				ID       string
				Managed  bool
				Snapshot string
			}
			d, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[match])
			if errors.Is(err, pgx.ErrTooManyRows) {
				return errManagedHost
			}
			if err != nil {
				return err
			}
			if d.Managed || d.Snapshot != event {
				return errManagedHost
			}
			device = d.ID
			var retained string
			err = tx.QueryRow(ctx, `SELECT id::text FROM omnitrix.events WHERE tenant=$1 AND id=$2 FOR KEY SHARE`, p.Tenant, event).Scan(&retained)
			if errors.Is(err, pgx.ErrNoRows) && requested != "" {
				event = ""
			} else if err != nil {
				return err
			}
		}
		if id == "" {
			saved, err = scanAsset(tx.QueryRow(ctx, `INSERT INTO omnitrix.assets (tenant, hostname, ip, owner_name, criticality)
				VALUES ($1,$2,$3,$4,$5) RETURNING `+assetFields, p.Tenant, input.Hostname, ip, input.Owner, input.Criticality))
		} else {
			status, action = http.StatusOK, "asset.updated"
			before, err = scanAsset(tx.QueryRow(ctx, `SELECT `+assetFields+` FROM omnitrix.assets
				WHERE tenant=$1 AND id=$2 FOR UPDATE`, p.Tenant, id))
			if err != nil {
				return err
			}
			if before.Revision != input.Revision {
				return errAssetRevision
			}
			saved, err = scanAsset(tx.QueryRow(ctx, `UPDATE omnitrix.assets
				SET hostname=$3, ip=$4, owner_name=$5, criticality=$6, revision=revision+1, updated_at=clock_timestamp()
				WHERE tenant=$1 AND id=$2 RETURNING `+assetFields,
				p.Tenant, id, input.Hostname, ip, input.Owner, input.Criticality))
		}
		if err != nil {
			return err
		}
		details := map[string]any{"after": saved.assetInput}
		if device != "" {
			if _, err = tx.Exec(ctx, `UPDATE omnitrix.devices SET asset_id=$3 WHERE tenant=$1 AND id=$2`, p.Tenant, device, saved.ID); err != nil {
				return err
			}
			details["device_id"] = device
		}
		if event != "" {
			if _, err = tx.Exec(ctx, `INSERT INTO omnitrix.asset_events (tenant,asset_id,event_id) VALUES ($1,$2,$3)`, p.Tenant, saved.ID, event); err != nil {
				return err
			}
			if err = auditRead(ctx, tx, p, "asset.event_linked", saved.ID, map[string]string{"event_id": event}); err != nil {
				return err
			}
			details["discovery_event_id"] = event
		}
		if id != "" {
			details["before"] = before.assetInput
		}
		return auditRead(ctx, tx, p, action, saved.ID, details)
	})
	if errors.Is(err, errManagedHost) {
		problem(w, http.StatusConflict, "This device changed, is ambiguous or is already managed. Refresh the inventory.")
		return
	}
	if errors.Is(err, errAssetRevision) {
		problem(w, http.StatusConflict, "The asset changed. Refresh and retry your edit.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, status, saved)
}

type assetAlert struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	CaseID string `json:"case_id,omitempty"`
}

type assetEvidence struct {
	ID       string       `json:"id"`
	Source   string       `json:"source"`
	SourceID string       `json:"source_event_id"`
	Alerts   []assetAlert `json:"alerts"`
}

func (s server) assetDetail(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	view := r.URL.Query().Get("view")
	if !slices.Contains([]string{"", "overview", "device", "evidence"}, view) {
		problem(w, http.StatusBadRequest, "Invalid asset detail view.")
		return
	}
	result := struct {
		Device   *discoveredHost      `json:"device,omitempty"`
		Asset    assetRow             `json:"asset"`
		Evidence *page[assetEvidence] `json:"evidence,omitempty"`
	}{}
	ctx, id := r.Context(), r.PathValue("id")
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var err error
		result.Asset, err = scanAsset(tx.QueryRow(ctx, `SELECT `+assetFields+` FROM omnitrix.assets WHERE tenant=$1 AND id=$2`, p.Tenant, id))
		if err != nil {
			return err
		}
		if view == "overview" {
			return nil
		}
		if view == "" || view == "device" {
			result.Device, err = managedDevice(r, tx, p, id)
			if err != nil || view == "device" {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
			return err
		}
		result.Evidence = &page[assetEvidence]{Items: []assetEvidence{}}
		rows, err := tx.Query(ctx, `WITH links AS (
			SELECT tenant,event_id FROM omnitrix.asset_events WHERE tenant=$1 AND asset_id=$2
			AND (nullif($3,'') IS NULL OR event_id>nullif($3,'')::uuid) ORDER BY event_id LIMIT $4
		)
		SELECT e.id::text,e.source,e.source_event_id,
			coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',a.id,'title',a.title,'case_id',coalesce(c.id,a.triage_case_id)))
				ORDER BY a.created_at DESC,a.id DESC)
				FROM omnitrix.alerts a LEFT JOIN omnitrix.cases c ON (c.tenant,c.alert_id)=(a.tenant,a.id)
				WHERE (a.tenant,a.event_id)=(e.tenant,e.id)), '[]'::jsonb)
		FROM links l JOIN omnitrix.events e ON (e.tenant,e.id)=(l.tenant,l.event_id) ORDER BY e.id`,
			p.Tenant, id, after, pageSize+1)
		if err != nil {
			return err
		}
		result.Evidence.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (assetEvidence, error) {
			var item assetEvidence
			err := row.Scan(&item.ID, &item.Source, &item.SourceID, &item.Alerts)
			return item, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if result.Evidence != nil && len(result.Evidence.Items) > pageSize {
		result.Evidence.Items = result.Evidence.Items[:pageSize]
		result.Evidence.Next = result.Evidence.Items[pageSize-1].ID
	}
	reply(w, http.StatusOK, result)
}

func (s server) changeAssetEvidence(w http.ResponseWriter, r *http.Request, p session) {
	eventID := r.PathValue("event")
	if !uuidPattern.MatchString(eventID) {
		problem(w, http.StatusNotFound, "Record not found.")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		action := "asset.event_unlinked"
		if r.Method == http.MethodPut {
			// Validate and link in one round trip. Lock both records against
			// deletion so retention cannot race the link installation.
			var exists, inserted bool
			err := tx.QueryRow(ctx, `WITH candidate AS (
				SELECT a.tenant,a.id AS asset_id,e.id AS event_id
				FROM omnitrix.assets a
				JOIN omnitrix.events e ON e.tenant=a.tenant AND e.id=$3
				WHERE a.tenant=$1 AND a.id=$2 FOR KEY SHARE OF a,e
			), linked AS (
				INSERT INTO omnitrix.asset_events (tenant,asset_id,event_id)
				SELECT tenant,asset_id,event_id FROM candidate
				ON CONFLICT DO NOTHING RETURNING 1
			)
			SELECT EXISTS(SELECT FROM candidate),EXISTS(SELECT FROM linked)`, p.Tenant, id, eventID).Scan(&exists, &inserted)
			if err != nil {
				return err
			}
			if !exists {
				return pgx.ErrNoRows
			}
			if !inserted {
				return nil
			}
			action = "asset.event_linked"
		} else {
			tag, err := tx.Exec(ctx, `DELETE FROM omnitrix.asset_events WHERE tenant=$1 AND asset_id=$2 AND event_id=$3`, p.Tenant, id, eventID)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
		}
		return auditRead(ctx, tx, p, action, id, map[string]string{"event_id": eventID})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, struct{}{})
}
