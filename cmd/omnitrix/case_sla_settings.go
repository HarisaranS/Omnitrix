package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

type caseSLAMinutes struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type caseSLASettings struct {
	Revision int64          `json:"revision"`
	Minutes  caseSLAMinutes `json:"minutes_by_severity"`
}

func (s server) effectiveCaseSLA(ctx context.Context, tx pgx.Tx, tenant string) (caseSLASettings, error) {
	var policy caseSLASettings
	err := tx.QueryRow(ctx, `SELECT revision,critical,high,medium,low FROM omnitrix.case_sla_settings WHERE tenant=$1`, tenant).
		Scan(&policy.Revision, &policy.Minutes.Critical, &policy.Minutes.High, &policy.Minutes.Medium, &policy.Minutes.Low)
	if errors.Is(err, pgx.ErrNoRows) {
		defaults := s.config.caseMinutes(tenant)
		policy.Minutes = caseSLAMinutes{Critical: defaults["critical"], High: defaults["high"], Medium: defaults["medium"], Low: defaults["low"]}
		return policy, nil
	}
	return policy, err
}

func (s server) getCaseSLASettings(w http.ResponseWriter, r *http.Request, p session) {
	var policy caseSLASettings
	err := s.db.transaction(r.Context(), p.Tenant, func(tx pgx.Tx) error {
		var err error
		policy, err = s.effectiveCaseSLA(r.Context(), tx, p.Tenant)
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, policy)
}

var errCaseSLARevision = errors.New("case SLA policy changed")

func (s server) saveCaseSLASettings(w http.ResponseWriter, r *http.Request, p session) {
	var policy caseSLASettings
	if !readJSON(w, r, 2048, &policy) {
		return
	}
	for _, minutes := range []int{policy.Minutes.Critical, policy.Minutes.High, policy.Minutes.Medium, policy.Minutes.Low} {
		if minutes < 1 || minutes > 43200 {
			problem(w, http.StatusBadRequest, "Set a deadline from 1 to 43200 minutes for each severity.")
			return
		}
	}
	if policy.Revision < 0 {
		problem(w, http.StatusBadRequest, "Provide a valid policy revision.")
		return
	}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// Share the case creation lock so the change and the first case using it have a defined order.
		if err := lockCaseOpening(ctx, tx, p.Tenant); err != nil {
			return err
		}
		previous, err := s.effectiveCaseSLA(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		if previous.Revision != policy.Revision {
			return errCaseSLARevision
		}
		if previous.Minutes == policy.Minutes && previous.Revision != 0 {
			return nil
		}
		policy.Revision++
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_sla_settings(tenant,revision,critical,high,medium,low)
			VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (tenant) DO UPDATE SET
			revision=excluded.revision,critical=excluded.critical,high=excluded.high,medium=excluded.medium,low=excluded.low`,
			p.Tenant, policy.Revision, policy.Minutes.Critical, policy.Minutes.High, policy.Minutes.Medium, policy.Minutes.Low); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "case.sla_policy_updated", p.Tenant, map[string]any{"previous": previous, "current": policy})
	})
	switch {
	case errors.Is(err, errCaseSLARevision):
		problem(w, http.StatusConflict, "The SLA policy changed. Reload the policy before saving.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, policy)
	}
}
