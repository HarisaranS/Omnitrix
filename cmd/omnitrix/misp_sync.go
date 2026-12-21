package main

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/threatintel"
	"github.com/jackc/pgx/v5"
)

var errOldMISPSnapshot = errors.New("older MISP snapshot")

func (s server) syncMISPIndicators(w http.ResponseWriter, r *http.Request) {
	c, ok := s.collectorCredential(w, r)
	if !ok {
		return
	}
	if c.Provider != "misp" {
		problem(w, http.StatusForbidden, "This credential cannot sync MISP indicators.")
		return
	}
	var input threatintel.MISPSnapshot
	if !readJSON(w, r, 2<<20, &input) {
		return
	}
	input.StartedAt = input.StartedAt.UTC().Truncate(time.Microsecond)
	now := time.Now().UTC()
	if input.Indicators == nil || len(input.Indicators) > threatintel.MISPIndicatorLimit ||
		input.StartedAt.Before(now.Add(-10*time.Minute)) || input.StartedAt.After(now.Add(time.Minute)) {
		problem(w, http.StatusBadRequest, "Invalid MISP snapshot timestamp or indicator count.")
		return
	}
	items := make([]indicatorRow, 0, len(input.Indicators))
	seen := make(map[threatintel.Indicator]bool, len(input.Indicators))
	for _, item := range input.Indicators {
		item.Value = threatintel.Canonical(item.Kind, item.Value)
		if item.Value == "" || seen[item] {
			problem(w, http.StatusBadRequest, "MISP snapshot contains an invalid or duplicate indicator.")
			return
		}
		seen[item] = true
		items = append(items, indicatorRow{Kind: item.Kind, Value: item.Value, Confidence: 50, Active: true,
			ExpiresAt: input.StartedAt.AddDate(0, 0, 7)})
	}

	ctx := r.Context()
	digest := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	feed := threatintel.MISPFeedPrefix + c.Source
	err := s.db.transaction(ctx, c.Tenant, func(tx pgx.Tx) error {
		var last *time.Time
		if err := tx.QueryRow(ctx, `SELECT ioc_sync_started_at FROM omnitrix.setup_collectors
			WHERE tenant=$1 AND source=$2 AND provider='misp' AND credential_digest=$3 FOR UPDATE`,
			c.Tenant, c.Source, digest[:]).Scan(&last); err != nil {
			return err
		}
		if last != nil {
			if input.StartedAt.Before(*last) {
				return errOldMISPSnapshot
			}
			if input.StartedAt.Equal(*last) {
				return nil
			}
		}
		if _, err := tx.Exec(ctx, upsertIndicatorsSQL, c.Tenant, feed, items); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.setup_collectors
			SET ioc_sync_started_at=$3,ioc_synced_at=clock_timestamp(),ioc_sync_count=$4 WHERE tenant=$1 AND source=$2`,
			c.Tenant, c.Source, input.StartedAt, len(items)); err != nil {
			return err
		}
		return audit(ctx, tx, c.Tenant, "collector:"+c.Source, "threat_intel.misp_synced", feed, map[string]int{"indicators": len(items)})
	})
	switch {
	case errors.Is(err, errOldMISPSnapshot):
		problem(w, http.StatusConflict, "A newer MISP snapshot was already applied.")
	case errors.Is(err, pgx.ErrNoRows):
		problem(w, http.StatusUnauthorized, "Invalid collector credential.")
	case err != nil:
		dbError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

type mispFeedHealth struct {
	Source        string     `json:"source"`
	Active        bool       `json:"active"`
	Stale         bool       `json:"stale"`
	State         *string    `json:"state,omitempty"`
	ErrorCode     *string    `json:"error_code,omitempty"`
	Attempt       *int       `json:"attempt,omitempty"`
	ReportedAt    *time.Time `json:"reported_at,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	LastSyncCount *int       `json:"last_sync_count,omitempty"`
}

func (s server) mispFeedStatus(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	var items []mispFeedHealth
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.source,c.credential_digest IS NOT NULL,
			coalesce(c.ioc_synced_at < statement_timestamp()-make_interval(mins=>c.stale_minutes),false),
			h.state,h.error_code,h.attempt,h.reported_at,c.ioc_synced_at,c.ioc_sync_count
			FROM omnitrix.setup_collectors c LEFT JOIN omnitrix.collector_health h ON (h.tenant,h.source)=(c.tenant,c.source)
			WHERE c.tenant=$1 AND c.provider='misp' ORDER BY c.source`, p.Tenant)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (mispFeedHealth, error) {
			var item mispFeedHealth
			err := row.Scan(&item.Source, &item.Active, &item.Stale, &item.State, &item.ErrorCode, &item.Attempt,
				&item.ReportedAt, &item.LastSyncedAt, &item.LastSyncCount)
			return item, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, struct {
		Items []mispFeedHealth `json:"items"`
	}{items})
}
