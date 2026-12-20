package main

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"
)

func statusBaseline(ctx context.Context, tx pgx.Tx, tenant string, job jiraSyncJob, local, remote string) error {
	_, err := tx.Exec(ctx, `UPDATE omnitrix.jira_sync SET local_status=$3,remote_status=$4
		WHERE tenant=$1 AND case_id=$2`, tenant, job.CaseID, local, remote)
	return err
}

func (s server) syncJiraStatus(ctx context.Context, tenant string, job jiraSyncJob, cfg *jiraSyncConfig, endpoint, token, remote string) (syncFailure, error) {
	var local, wanted string
	var blocked syncFailure
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if err := syncFence(ctx, tx, tenant, job); err != nil {
			return err
		}
		var previousLocal, previousRemote *string
		if err := tx.QueryRow(ctx, `SELECT local_status,remote_status FROM omnitrix.jira_sync
			WHERE tenant=$1 AND case_id=$2`, tenant, job.CaseID).Scan(&previousLocal, &previousRemote); err != nil {
			return err
		}
		var note string
		var held bool
		if err := tx.QueryRow(ctx, `SELECT status,note,EXISTS (SELECT FROM omnitrix.responses r WHERE r.tenant=c.tenant
			AND r.case_id=c.id AND r.playbook='hold_disposition' AND r.state='active' AND r.active_until>clock_timestamp())
			FROM omnitrix.cases c WHERE tenant=$1 AND id=$2 FOR UPDATE`, tenant, job.CaseID).Scan(&local, &note, &held); err != nil {
			return err
		}
		// Existing linked cases establish a baseline before either system can overwrite the other.
		if previousLocal == nil || previousRemote == nil {
			return statusBaseline(ctx, tx, tenant, job, local, remote)
		}
		if *previousLocal != local {
			if cfg.StatusIDs[local] == remote {
				if err := statusBaseline(ctx, tx, tenant, job, local, remote); err != nil {
					return err
				}
				return audit(ctx, tx, tenant, "system:jira-sync", "integration.jira_status_reconciled", job.CaseID,
					map[string]string{"issue_key": job.Key, "status": local, "jira_status_id": remote})
			}
			wanted = cfg.StatusIDs[local]
			return nil
		}
		if *previousRemote == remote {
			return nil
		}
		var imported string
		for state, id := range cfg.StatusIDs {
			if id == remote {
				imported = state
				break
			}
		}
		if imported == "" {
			blocked.code = "unmapped_status"
			return nil
		}
		if imported == local {
			return statusBaseline(ctx, tx, tenant, job, local, remote)
		}
		if held {
			blocked.code = "disposition_held"
			return nil
		}
		if note == "" && (imported == "confirmed" || imported == "benign") {
			note = "Disposition synchronized from Jira " + job.Key + "."
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.cases SET status=$3,note=$4,revision=revision+1,updated_at=clock_timestamp(),
			resolved_at=CASE WHEN $3 IN ('confirmed','benign') THEN
				CASE WHEN status IN ('confirmed','benign') THEN coalesce(resolved_at,updated_at) ELSE statement_timestamp() END END
			WHERE tenant=$1 AND id=$2`, tenant, job.CaseID, imported, note); err != nil {
			return err
		}
		if err := statusBaseline(ctx, tx, tenant, job, imported, remote); err != nil {
			return err
		}
		return audit(ctx, tx, tenant, "system:jira-sync", "integration.jira_status_imported", job.CaseID,
			map[string]string{"issue_key": job.Key, "previous_status": local, "status": imported})
	})
	if err != nil || wanted == "" {
		return blocked, err
	}
	var available struct {
		Transitions []struct {
			ID string
			To struct{ ID string }
		}
	}
	result := s.jiraJSON(ctx, http.MethodGet, endpoint+"/transitions", token, nil, &available)
	if result.code != "" {
		return syncFailure{result.code, result.delay}, nil
	}
	var transition string
	for _, candidate := range available.Transitions {
		if candidate.To.ID == wanted && jiraIssueType.MatchString(candidate.ID) {
			transition = candidate.ID
			break
		}
	}
	if transition == "" {
		return syncFailure{code: "transition_unavailable"}, nil
	}
	result = s.jiraJSON(ctx, http.MethodPost, endpoint+"/transitions", token, map[string]any{"transition": map[string]string{"id": transition}}, nil)
	if result.code != "" {
		return syncFailure{result.code, result.delay}, nil
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if err := syncFence(ctx, tx, tenant, job); err != nil {
			return err
		}
		if err := statusBaseline(ctx, tx, tenant, job, local, wanted); err != nil {
			return err
		}
		return audit(ctx, tx, tenant, "system:jira-sync", "integration.jira_status_exported", job.CaseID,
			map[string]string{"issue_key": job.Key, "status": local, "jira_status_id": wanted})
	})
	return syncFailure{}, err
}
