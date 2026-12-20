package main

import (
	"net/http"

	"github.com/jackc/pgx/v5"
)

func (s server) endpointEvidence(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	result := page[eventRow]{Items: []eventRow{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var source string
		var providerTenant, finding *string
		err := tx.QueryRow(ctx, `SELECT e.source,e.normalized->'endpoint'->>'provider_tenant_id',e.normalized->'endpoint'->>'alert_id'
			FROM omnitrix.alerts a JOIN omnitrix.events e ON e.tenant=a.tenant AND e.id=a.event_id
			WHERE a.tenant=$1 AND a.id=$2`, p.Tenant, id).Scan(&source, &providerTenant, &finding)
		if err != nil {
			return err
		}
		if finding == nil || providerTenant == nil {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT `+eventFields+`
			FROM omnitrix.events e WHERE e.tenant=$1 AND e.source=$2 AND e.normalized ? 'endpoint'
			AND e.normalized->'endpoint'->>'provider_tenant_id'=$3 AND e.normalized->'endpoint'->>'alert_id'=$4
			ORDER BY (e.normalized->>'time')::bigint DESC,e.id DESC LIMIT 10`, p.Tenant, source, *providerTenant, *finding)
		if err != nil {
			return err
		}
		result.Items, err = scanEvents(rows)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "evidence.endpoint_read", id, map[string]int{"snapshots": len(result.Items)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}
