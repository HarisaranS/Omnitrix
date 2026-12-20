package main

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type connectorHistoryEntry struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	State      *string   `json:"state,omitempty"`
	ErrorCode  *string   `json:"error_code,omitempty"`
	Attempt    *int      `json:"attempt,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

func (s server) connectorHistory(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	source := r.URL.Query().Get("source")
	if !identifier.MatchString(source) {
		problem(w, http.StatusBadRequest, "Choose a source for health history.")
		return
	}
	ctx := r.Context()
	result := page[connectorHistoryEntry]{Items: []connectorHistoryEntry{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text,kind,state,error_code,attempt,recorded_at
			FROM omnitrix.connector_history WHERE tenant=$1 AND source=$2 AND ($3='' OR (recorded_at,id) <
				(SELECT recorded_at,id FROM omnitrix.connector_history WHERE tenant=$1 AND source=$2 AND id=nullif($3,'')::uuid))
			ORDER BY recorded_at DESC,id DESC LIMIT $4`, p.Tenant, source, after, pageSize+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (connectorHistoryEntry, error) {
			var item connectorHistoryEntry
			err := row.Scan(&item.ID, &item.Kind, &item.State, &item.ErrorCode, &item.Attempt, &item.RecordedAt)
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
		result.Next = result.Items[pageSize-1].ID
	}
	reply(w, http.StatusOK, result)
}

func (s server) sweepSourceWatch(ctx context.Context, tenant string) error {
	return s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var acquired bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,16))", tenant).Scan(&acquired); err != nil || !acquired {
			return err
		}
		policies, err := s.sourcePolicies(ctx, tx, tenant)
		if err != nil {
			return err
		}
		sources := make([]string, 0, len(policies))
		minutes := make([]int32, 0, len(policies))
		for _, source := range policies {
			sources = append(sources, source.Source)
			minutes = append(minutes, int32(source.StaleMinutes))
		}
		// Removing a monitored source clears its active episode and preserves its history.
		if _, err := tx.Exec(ctx, `WITH removed AS (
			DELETE FROM omnitrix.source_watch WHERE tenant=$1 AND NOT (source=ANY($2::text[]))
			RETURNING source,missing_since
		) INSERT INTO omnitrix.connector_history(tenant,source,kind)
		  SELECT $1,source,'monitoring_stopped' FROM removed WHERE missing_since IS NOT NULL`, tenant, sources); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.source_watch(tenant,source)
			SELECT $1,source FROM unnest($2::text[]) AS source ON CONFLICT DO NOTHING`, tenant, sources); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `WITH readings AS (
			SELECT w.source, greatest(w.monitoring_since,last_event.received_at)+make_interval(mins=>configured.minutes)
				<= statement_timestamp() AS missing
			FROM unnest($2::text[],$3::int[]) AS configured(source,minutes)
			JOIN omnitrix.source_watch w ON w.tenant=$1 AND w.source=configured.source
			LEFT JOIN LATERAL (SELECT received_at FROM omnitrix.events
				WHERE tenant=$1 AND source=w.source AND NOT was_replayed ORDER BY received_at DESC,id DESC LIMIT 1) last_event ON true
		), changed AS (
			UPDATE omnitrix.source_watch w SET missing_since=CASE WHEN r.missing THEN statement_timestamp() END
			FROM readings r WHERE w.tenant=$1 AND w.source=r.source AND (w.missing_since IS NOT NULL)<>r.missing
			RETURNING w.source,r.missing
		) INSERT INTO omnitrix.connector_history(tenant,source,kind)
		  SELECT $1,source,CASE WHEN missing THEN 'missing' ELSE 'recovered' END FROM changed`, tenant, sources, minutes); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `DELETE FROM omnitrix.connector_history WHERE tenant=$1 AND id IN
			(SELECT id FROM omnitrix.connector_history WHERE tenant=$1 AND recorded_at<statement_timestamp()-interval '30 days'
			 ORDER BY recorded_at,id LIMIT 256)`, tenant); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM omnitrix.failed_records WHERE tenant=$1 AND id IN
			(SELECT id FROM omnitrix.failed_records WHERE tenant=$1 AND created_at<statement_timestamp()-interval '7 days'
			 ORDER BY created_at,id LIMIT 256 FOR UPDATE SKIP LOCKED)`, tenant)
		return err
	})
}

func (s server) sourceWatchWorker(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		for _, tenant := range s.config.Tenants {
			if ctx.Err() != nil {
				return
			}
			task, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.sweepSourceWatch(task, tenant)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("connector health sweep failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
