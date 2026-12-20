package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type jiraSyncJob struct {
	CaseID, DeliveryID, Key, Lease string
	Offset, Failures               int
}

type syncFailure struct {
	code  string
	delay time.Duration
}

func (s server) jiraJSON(ctx context.Context, method, endpoint, token string, body, out any) deliveryResult {
	response, failure := s.integrationRequest(ctx, method, endpoint, token, body)
	if failure.code != "" {
		return failure
	}
	defer response.Body.Close()
	if out != nil && json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(out) != nil {
		return deliveryResult{code: "unexpected_response", retry: true}
	}
	return deliveryResult{}
}

func (s server) claimJiraSync(ctx context.Context, tenant string, jira jiraDestination) (jiraSyncJob, error) {
	var job jiraSyncJob
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.jira_sync(tenant,case_id,delivery_id)
			SELECT d.tenant,d.case_id,d.id FROM omnitrix.case_deliveries d WHERE d.tenant=$1 AND d.kind='jira'
			AND d.state='delivered' AND d.destination=$2 AND d.issue_key IS NOT NULL AND NOT EXISTS (
				SELECT FROM omnitrix.jira_sync j WHERE j.tenant=d.tenant AND j.case_id=d.case_id)
			LIMIT 32 ON CONFLICT DO NOTHING`, tenant, jira.binding()); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `WITH due AS (
			SELECT j.case_id,d.issue_key FROM omnitrix.jira_sync j JOIN omnitrix.case_deliveries d
				ON d.tenant=j.tenant AND d.id=j.delivery_id AND d.case_id=j.case_id
			WHERE j.tenant=$1 AND j.next_at<=statement_timestamp() AND d.kind='jira' AND d.state='delivered' AND d.destination=$2
			ORDER BY j.next_at,j.case_id LIMIT 1 FOR UPDATE OF j SKIP LOCKED
		) UPDATE omnitrix.jira_sync j SET lease=gen_random_uuid(),next_at=statement_timestamp()+interval '90 seconds'
		FROM due WHERE j.tenant=$1 AND j.case_id=due.case_id
		RETURNING j.case_id::text,j.delivery_id::text,due.issue_key,j.lease::text,j.comment_offset,j.failures`, tenant, jira.binding()).
			Scan(&job.CaseID, &job.DeliveryID, &job.Key, &job.Lease, &job.Offset, &job.Failures)
	})
	return job, err
}

func syncFence(ctx context.Context, tx pgx.Tx, tenant string, job jiraSyncJob) error {
	var exists int
	return tx.QueryRow(ctx, `SELECT 1 FROM omnitrix.jira_sync WHERE tenant=$1 AND case_id=$2 AND lease=$3
		AND next_at>statement_timestamp() FOR UPDATE`, tenant, job.CaseID, job.Lease).Scan(&exists)
}

func (s server) finishJiraSync(ctx context.Context, tenant string, job jiraSyncJob, failure syncFailure) error {
	return s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var previous string
		err := tx.QueryRow(ctx, `SELECT coalesce(error_code,'') FROM omnitrix.jira_sync
			WHERE tenant=$1 AND case_id=$2 AND lease=$3 FOR UPDATE`, tenant, job.CaseID, job.Lease).Scan(&previous)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		failures, delay := 0, 30*time.Second
		if failure.code != "" {
			failures = min(job.Failures+1, 8)
			delay = max(time.Duration(1<<failures)*time.Second, failure.delay)
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.jira_sync SET lease=NULL,next_at=statement_timestamp()+make_interval(secs=>$4),
			failures=$5,error_code=nullif($6,''),checked_at=statement_timestamp() WHERE tenant=$1 AND case_id=$2 AND lease=$3`,
			tenant, job.CaseID, job.Lease, delay.Seconds(), failures, failure.code); err != nil {
			return err
		}
		if previous == failure.code {
			return nil
		}
		action := "integration.jira_sync_recovered"
		if failure.code != "" {
			action = "integration.jira_sync_delayed"
		}
		return audit(ctx, tx, tenant, "system:jira-sync", action, job.CaseID, map[string]string{"issue_key": job.Key, "error_code": failure.code})
	})
}

func (s server) syncJiraCase(ctx context.Context, tenant string, jira jiraDestination) (bool, error) {
	job, err := s.claimJiraSync(ctx, tenant, jira)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	work, cancel := context.WithTimeout(ctx, 55*time.Second)
	failure, err := s.syncJiraCaseWork(work, tenant, job, jira)
	cancel()
	if err != nil {
		return true, err
	}
	return true, s.finishJiraSync(ctx, tenant, job, failure)
}

func (s server) syncJiraCaseWork(ctx context.Context, tenant string, job jiraSyncJob, jira jiraDestination) (syncFailure, error) {
	if !jiraIssueKey.MatchString(job.Key) || !strings.HasPrefix(job.Key, jira.ProjectKey+"-") {
		return syncFailure{code: "configuration"}, nil
	}
	token, err := readIntegrationSecret(jira.TokenFile)
	if err != nil || len(token) < 10 || len(token) > 4096 || !apiTokenPattern.MatchString(token) {
		return syncFailure{code: "credential"}, nil
	}
	api := "https://api.atlassian.com/ex/jira/" + jira.CloudID + "/rest/api/3/"
	var identity struct {
		AccountID string `json:"accountId"`
	}
	if result := s.jiraJSON(ctx, http.MethodGet, api+"myself", token, nil, &identity); result.code != "" {
		return syncFailure{result.code, result.delay}, nil
	}
	if identity.AccountID != jira.Sync.AccountID {
		return syncFailure{code: "account_mismatch"}, nil
	}
	endpoint := api + "issue/" + job.Key
	var issue struct {
		Key    string
		Fields struct {
			Status  struct{ ID string }
			Project struct{ Key string }
		}
	}
	if result := s.jiraJSON(ctx, http.MethodGet, endpoint+"?fields=status,project", token, nil, &issue); result.code != "" {
		return syncFailure{result.code, result.delay}, nil
	}
	if issue.Key != job.Key || issue.Fields.Project.Key != jira.ProjectKey || !jiraIssueType.MatchString(issue.Fields.Status.ID) {
		return syncFailure{code: "issue_mismatch"}, nil
	}
	statusFailure, err := s.syncJiraStatus(ctx, tenant, job, jira.Sync, endpoint, token, issue.Fields.Status.ID)
	if err != nil {
		return syncFailure{}, err
	}
	// Rate limiting applies to the authenticated provider. Defer other requests for this issue.
	if statusFailure.code == "rate_limited" {
		return statusFailure, nil
	}
	commentFailure, err := s.syncJiraComments(ctx, tenant, job, jira.Sync, endpoint, token)
	if err != nil {
		return syncFailure{}, err
	}
	if commentFailure.code != "" {
		return commentFailure, nil
	}
	return statusFailure, nil
}

func (s server) jiraSyncWorker(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for _, tenant := range s.config.Tenants {
			jira := s.config.caseIntegrations[tenant].Jira
			if jira == nil || jira.Sync == nil {
				continue
			}
			task, cancel := context.WithTimeout(ctx, 70*time.Second)
			_, err := s.syncJiraCase(task, tenant, *jira)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("Jira case sync failed", "tenant", tenant, "type", errorType(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
