package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type discoveredHost struct {
	ID           string    `json:"id"`
	DeviceID     string    `json:"device_id,omitempty"`
	Provider     string    `json:"provider,omitempty"`
	Hostname     string    `json:"hostname"`
	Platform     string    `json:"platform"`
	Source       string    `json:"source"`
	Event        string    `json:"event_id,omitempty"`
	Snapshot     string    `json:"snapshot"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Observations int64     `json:"observations"`
}

const deviceSelect = `SELECT d.id::text, CASE WHEN left(d.identity_key,3)='id:' THEN substr(d.identity_key,4) ELSE '' END,
 d.provider, d.hostname,d.platform,d.source,coalesce(e.id::text,''),d.latest_event::text,d.first_seen,d.last_seen,d.observations
 FROM omnitrix.devices d LEFT JOIN omnitrix.events e ON (e.tenant,e.id)=(d.tenant,d.latest_event)
 WHERE d.tenant=$1 `

func (s server) discoverAssets(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	result := page[discoveredHost]{}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deviceSelect+`AND d.asset_id IS NULL AND d.id>coalesce(nullif($2,'')::uuid,'00000000-0000-0000-0000-000000000000'::uuid)
 ORDER BY d.id LIMIT $3`, p.Tenant, after, pageSize+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[discoveredHost])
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

func managedDevice(r *http.Request, tx pgx.Tx, p session, id string) (*discoveredHost, error) {
	rows, err := tx.Query(r.Context(), deviceSelect+" AND d.asset_id=$2", p.Tenant, id)
	if err != nil {
		return nil, err
	}
	device, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[discoveredHost])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &device, err
}
