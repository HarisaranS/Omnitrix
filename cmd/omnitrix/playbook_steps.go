package main

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type playbookStep struct {
	Action   string `json:"action"`
	Minutes  int    `json:"duration_minutes"`
	Status   string `json:"case_status,omitempty"`
	Severity string `json:"severity,omitempty"`
}

type playbookStepPreview struct {
	playbookStep
	Matches bool   `json:"matches"`
	Result  string `json:"result,omitempty"`
}

func validatedSteps(steps []playbookStep) (int, bool) {
	if len(steps) < 1 || len(steps) > 2 {
		return 0, false
	}
	longest := 0
	actions := map[string]bool{}
	for _, step := range steps {
		if responseEffect(step.Action) == "" || actions[step.Action] || step.Minutes < 1 || step.Minutes > 60 ||
			!slices.Contains([]string{"", "open", "investigating", "confirmed", "benign"}, step.Status) ||
			!slices.Contains([]string{"", "low", "medium", "high", "critical"}, step.Severity) {
			return 0, false
		}
		actions[step.Action] = true
		longest = max(longest, step.Minutes)
	}
	return longest, true
}

func executeCaseSteps(ctx context.Context, tx pgx.Tx, p session, caseID string, run responseRun) (string, string, error) {
	// The case and parent run are already locked. Only case-local effects are
	// written in the savepoint, so a failed step can undo all earlier effects.
	effects, err := tx.Begin(ctx)
	if err != nil {
		return "", "", err
	}
	defer effects.Rollback(ctx)
	type outcome struct {
		number int
		action string
		result string
	}
	outcomes := make([]outcome, 0, len(run.Steps))
	failed := false
	for index, step := range run.Steps {
		item := outcome{number: index + 1, action: step.Action, result: "skipped"}
		if step.Matches {
			_, err := effects.Exec(ctx, `INSERT INTO omnitrix.responses
				(tenant,case_id,playbook,version,case_revision,duration_minutes,requester,reviewer,state,reason,active_until,parent_run)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active',$9,statement_timestamp()+$6::int*interval '1 minute',$10)`,
				p.Tenant, caseID, step.Action, run.Version, run.Revision, step.Minutes, run.Requester, p.Subject, run.Reason, run.ID)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.ConstraintName == "case_response_inflight" {
				item.result = "conflict"
				failed = true
			} else if err != nil {
				return "", "", err
			} else {
				item.result = "applied"
			}
		}
		outcomes = append(outcomes, item)
		if failed {
			break
		}
	}
	state, action := "active", "executed"
	if failed {
		err = effects.Rollback(ctx)
		state, action = "failed", "failed"
	} else {
		err = effects.Commit(ctx)
	}
	if err != nil {
		return "", "", err
	}
	for _, item := range outcomes {
		if failed && item.result == "applied" {
			item.result = "rolled_back"
		}
		run.Steps[item.number-1].Result = item.result
		if err := audit(ctx, tx, p.Tenant, p.actor(), "response.step_"+item.result, run.ID, map[string]any{
			"case_id": caseID, "step": item.number, "action": item.action,
		}); err != nil {
			return "", "", err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE omnitrix.responses SET step_preview=$3 WHERE tenant=$1 AND id=$2`,
		p.Tenant, run.ID, run.Steps); err != nil {
		return "", "", err
	}
	return state, action, nil
}

func canSubmitSequence(run responseRun) bool {
	return run.Playbook != "sequence" || slices.ContainsFunc(run.Steps, func(step playbookStepPreview) bool { return step.Matches })
}
