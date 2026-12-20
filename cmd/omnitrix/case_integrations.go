package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

const deliveryMaxAttempts = 6

type deliveryStatus struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	State     string     `json:"state"`
	Attempt   int        `json:"attempt"`
	Next      *time.Time `json:"next_attempt_at,omitempty"`
	ErrorCode *string    `json:"error_code,omitempty"`
	IssueKey  *string    `json:"issue_key,omitempty"`
	IssueURL  *string    `json:"issue_url,omitempty"`
}

const deliveryFields = `id::text,kind,state,attempt,CASE WHEN state='retrying' THEN available_at END,error_code,issue_key,issue_url`

func scanDelivery(row pgx.Row) (deliveryStatus, error) {
	var d deliveryStatus
	err := row.Scan(&d.ID, &d.Kind, &d.State, &d.Attempt, &d.Next, &d.ErrorCode, &d.IssueKey, &d.IssueURL)
	return d, err
}

func (s server) caseDeliveryStatus(w http.ResponseWriter, r *http.Request, p session) {
	type syncStatus struct {
		CheckedAt *time.Time `json:"checked_at,omitempty"`
		ErrorCode *string    `json:"error_code,omitempty"`
	}
	type status struct {
		JiraSync    *syncStatus      `json:"jira_sync,omitempty"`
		JiraEnabled bool             `json:"jira_enabled"`
		Items       []deliveryStatus `json:"items"`
	}
	result := status{JiraEnabled: s.config.caseIntegrations[p.Tenant].Jira != nil, Items: []deliveryStatus{}}
	ctx, id := r.Context(), r.PathValue("id")
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var exists int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM omnitrix.cases WHERE tenant=$1 AND id=$2", p.Tenant, id).Scan(&exists); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+deliveryFields+" FROM omnitrix.case_deliveries WHERE tenant=$1 AND case_id=$2 ORDER BY kind", p.Tenant, id)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (deliveryStatus, error) { return scanDelivery(row) })
		if err != nil {
			return err
		}
		if jira := s.config.caseIntegrations[p.Tenant].Jira; jira != nil && jira.Sync != nil {
			var sync syncStatus
			err = tx.QueryRow(ctx, `SELECT j.checked_at,j.error_code FROM omnitrix.case_deliveries d
				LEFT JOIN omnitrix.jira_sync j ON j.tenant=d.tenant AND j.delivery_id=d.id
				WHERE d.tenant=$1 AND d.case_id=$2 AND d.kind='jira' AND d.state='delivered' AND d.destination=$3`,
				p.Tenant, id, jira.binding()).Scan(&sync.CheckedAt, &sync.ErrorCode)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err == nil {
				result.JiraSync = &sync
			}
		}
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func (s server) queueJira(w http.ResponseWriter, r *http.Request, p session) {
	var input struct{}
	if !readJSON(w, r, 256, &input) {
		return
	}
	jira := s.config.caseIntegrations[p.Tenant].Jira
	if jira == nil {
		problem(w, http.StatusConflict, "Jira is not configured for this workspace.")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	var result deliveryStatus
	status := http.StatusOK
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_deliveries (tenant,case_id,kind,destination)
			SELECT tenant,id,'jira',$3 FROM omnitrix.cases WHERE tenant=$1 AND id=$2
			ON CONFLICT (tenant,case_id,kind) DO NOTHING`, p.Tenant, id, jira.binding())
		if err != nil {
			return err
		}
		result, err = scanDelivery(tx.QueryRow(ctx, "SELECT "+deliveryFields+
			" FROM omnitrix.case_deliveries WHERE tenant=$1 AND case_id=$2 AND kind='jira'", p.Tenant, id))
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		status = http.StatusAccepted
		return audit(ctx, tx, p.Tenant, p.actor(), "integration.jira_queued", id, map[string]string{"project": jira.ProjectKey})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, status, result)
}

type deliveryJob struct {
	ID, CaseID, Kind, Destination, Severity string
	Attempt                                 int
	Reconcile                               bool
}

type deliveryResult struct {
	code, key, issueURL string
	retry, reconcile    bool
	delay               time.Duration
}

func (s server) deliverCaseJob(ctx context.Context, tenant string) (bool, error) {
	var job deliveryJob
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		// Mark a Jira attempt potentially ambiguous before leaving the transaction.
		// After a crash or lease expiry, a new worker may only reconcile that attempt.
		return tx.QueryRow(ctx, `WITH task AS (
			SELECT d.id,d.reconcile,a.severity FROM omnitrix.case_deliveries d
			JOIN omnitrix.cases c ON (c.tenant,c.id)=(d.tenant,d.case_id)
			JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
			WHERE d.tenant=$1 AND d.state IN ('pending','working','retrying') AND d.available_at<=statement_timestamp()
			ORDER BY d.available_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
		) UPDATE omnitrix.case_deliveries d SET state='working',attempt=attempt+1,
			available_at=statement_timestamp()+interval '45 seconds',reconcile=(d.kind='jira')
		FROM task WHERE d.tenant=$1 AND d.id=task.id
		RETURNING d.id::text,d.case_id::text,d.kind,d.destination,task.severity,d.attempt,task.reconcile`, tenant).
			Scan(&job.ID, &job.CaseID, &job.Kind, &job.Destination, &job.Severity, &job.Attempt, &job.Reconcile)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	result := deliveryResult{code: "attempt_limit", reconcile: job.Reconcile}
	if job.Attempt <= deliveryMaxAttempts || (job.Kind == "jira" && job.Reconcile) {
		result = s.sendCaseDelivery(ctx, tenant, job)
	}
	state := "delivered"
	delay := time.Duration(0)
	if result.code != "" {
		state = "failed"
		if result.retry && job.Attempt < deliveryMaxAttempts {
			state = "retrying"
			delay = max(time.Duration(1<<job.Attempt)*time.Second, result.delay)
		} else if result.reconcile {
			result.code = "delivery_unknown"
		}
	}
	// A fence on the claim attempt prevents a late completion from overwriting a new claim.
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE omnitrix.case_deliveries SET state=$4, error_code=nullif($5,''),
			available_at=statement_timestamp()+make_interval(secs=>$6),reconcile=$7,
			issue_key=nullif($8,''),issue_url=nullif($9,'')
			WHERE tenant=$1 AND id=$2 AND attempt=$3 AND state='working'`,
			tenant, job.ID, job.Attempt, state, result.code, delay.Seconds(), result.reconcile, result.key, result.issueURL)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return audit(ctx, tx, tenant, "system:case-integrations", "integration."+job.Kind+"_"+state, job.CaseID,
			map[string]any{"job_id": job.ID, "attempt": job.Attempt, "error_code": result.code, "issue_key": result.key,
				"retry_after_seconds": delay.Seconds()})
	})
	return true, err
}

func (s server) integrationWorker(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for _, tenant := range s.config.Tenants {
			if ctx.Err() != nil {
				return
			}
			if _, enabled := s.config.caseIntegrations[tenant]; !enabled {
				continue
			}
			task, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, err := s.deliverCaseJob(task, tenant)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("case integration delivery failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
