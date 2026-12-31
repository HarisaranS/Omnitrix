package main

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	maxExpandedPlaybookSteps = 32
	maxSubWorkflowDepth      = 4
)

type playbookChild struct {
	Title   string         `json:"title"`
	Minutes int            `json:"duration_minutes"`
	Steps   []playbookStep `json:"steps"`
	Wait    int            `json:"wait_seconds,omitempty"`
}

type playbookStep struct {
	SubWorkflowID string         `json:"sub_workflow_id,omitempty"`
	SubWorkflow   *playbookChild `json:"sub_workflow,omitempty"`
	Retries       int            `json:"retries,omitempty"`
	Backoff       int            `json:"backoff_seconds,omitempty"`
	Delay         int            `json:"delay_seconds,omitempty"`
	Action        string         `json:"action"`
	Minutes       int            `json:"duration_minutes"`
	Status        string         `json:"case_status,omitempty"`
	Severity      string         `json:"severity,omitempty"`
	Branch        string         `json:"branch,omitempty"`
	ErrorBranch   string         `json:"error_branch,omitempty"`
}

type playbookReference struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type playbookStepPreview struct {
	EffectID        string              `json:"effect_id,omitempty"`
	CallPath        []int               `json:"call_path,omitempty"`
	OnError         bool                `json:"on_error,omitempty"`
	ErrorCalls      []int               `json:"error_calls,omitempty"`
	ErrorMatch      bool                `json:"error_match,omitempty"`
	SkipRecovery    bool                `json:"skip_recovery,omitempty"`
	ErrorBranchPath []string            `json:"error_branch_path,omitempty"`
	RecoveryDepths  []int               `json:"recovery_depths,omitempty"`
	Attempts        int                 `json:"attempts,omitempty"`
	ChildID         string              `json:"child_playbook_id,omitempty"`
	ChildTitle      string              `json:"child_playbook_title,omitempty"`
	ChildPath       []playbookReference `json:"child_playbook_path,omitempty"`
	playbookStep
	Matches bool   `json:"matches"`
	Result  string `json:"result,omitempty"`
}

func versionForSteps(steps []playbookStepPreview) int {
	if slices.ContainsFunc(steps, func(step playbookStepPreview) bool { return step.ErrorBranch != "" }) {
		return recoveryBranchResponseVersion
	}
	return responseVersion
}

// Resolve by tenant-scoped ID, independently of any previously stored snapshot.
// The saved result is a bounded tree even when the same playbook is reused on
// different branches. Only a reference repeated on its current path is a cycle.
func resolveSubWorkflows(steps []playbookStep, load func(string) (authoredPlaybook, error)) error {
	definitions := map[string]authoredPlaybook{}
	visiting := map[string]bool{}
	remaining := maxExpandedPlaybookSteps
	var resolve func([]playbookStep, int) error
	resolve = func(steps []playbookStep, depth int) error {
		for i := range steps {
			step := &steps[i]
			step.SubWorkflow = nil
			if step.Action != "sub_workflow" {
				remaining--
				if remaining < 0 {
					return errPlaybookSteps
				}
				continue
			}
			id := step.SubWorkflowID
			if !uuidPattern.MatchString(id) {
				return errSubWorkflow
			}
			if visiting[id] {
				return errSubWorkflowCycle
			}
			if depth >= maxSubWorkflowDepth {
				return errSubWorkflowDepth
			}
			definition, cached := definitions[id]
			if !cached {
				var err error
				definition, err = load(id)
				if err != nil {
					return err
				}
				definitions[id] = definition
			}
			childSteps := slices.Clone(definition.Steps)
			if definition.Action != "sequence" {
				childSteps = []playbookStep{{Action: definition.Action, Minutes: definition.Minutes}}
			}
			if definition.Wait > 0 {
				remaining--
				if remaining < 0 {
					return errPlaybookSteps
				}
			}
			visiting[id] = true
			err := resolve(childSteps, depth+1)
			delete(visiting, id)
			if err != nil {
				return err
			}
			minutes, ok := validatedSteps(childSteps)
			if !ok {
				return errPlaybookSteps
			}
			step.SubWorkflow = &playbookChild{Title: definition.Title, Minutes: minutes, Steps: childSteps, Wait: definition.Wait}
		}
		return nil
	}
	return resolve(steps, 0)
}

func playbookFootprint(steps []playbookStep, effects map[string]bool) int {
	size := 0
	for _, step := range steps {
		if child := step.SubWorkflow; child != nil {
			childEffects := effects
			if step.Branch == "error" {
				childEffects = nil
			}
			size += playbookFootprint(child.Steps, childEffects)
			if child.Wait > 0 {
				size++
			}
			continue
		}
		size++
		if effects != nil && step.Branch != "error" && responseEffect(step.Action) != "" {
			effects[step.Action] = true
		}
	}
	return size
}

func validatedSteps(steps []playbookStep) (int, bool) {
	if len(steps) < 1 || len(steps) > 16 {
		return 0, false
	}
	switching := steps[0].Branch == "case1"
	branching := switching || steps[0].Branch == "if"
	longest := 0
	actions := map[[2]string]bool{}
	branchCounts := map[string]int{}
	actionCounts := map[string]int{}
	waits := 0
	pathOrder := map[string]int{"if": 1, "else": 2, "merge": 3}
	fallback := "else"
	if switching {
		pathOrder = map[string]int{"case1": 1, "case2": 2, "case3": 3, "default": 4, "merge": 5}
		fallback = "default"
	}
	branchActions := map[string]bool{}
	previousPath := 0
	expanded := len(steps)
	errorPath := false
	errorBranch := ""
	for index, step := range steps {
		if (step.Retries == 0 && step.Backoff != 0) ||
			(step.Retries != 0 && (step.Action == "wait" || step.Retries < 1 || step.Retries > 3 || step.Backoff < 1 || step.Backoff > 300)) {
			return 0, false
		}
		if step.Action == "wait" {
			waits++
			if waits > 6 || step.Minutes != 0 || step.Delay < 1 || step.Delay > 3600 {
				return 0, false
			}
		}
		if step.Branch == "error" {
			first := step.ErrorBranch != errorBranch
			if first && !errorBranchFollows(errorBranch, step.ErrorBranch) {
				return 0, false
			}
			errorBranch = step.ErrorBranch
			hasFilter := step.Status != "" || step.Severity != ""
			if hasFilter != (first && conditionalErrorBranch(errorBranch)) || !validPlaybookCondition(step) {
				return 0, false
			}
			if step.Action == "wait" {
				if index == 0 || (errorBranch == "" && !errorPath) ||
					index == len(steps)-1 || steps[index+1].Branch != "error" || steps[index+1].ErrorBranch != errorBranch {
					return 0, false
				}
				continue
			}
			if index == 0 || step.Delay != 0 {
				return 0, false
			}
			duration, name := step.Minutes, step.Action
			if step.Action == "sub_workflow" && step.SubWorkflow != nil {
				if step.Minutes != 0 || step.Retries != 0 {
					return 0, false
				}
				child := step.SubWorkflow
				duration, name = child.Minutes, step.SubWorkflowID
				expanded += playbookFootprint(child.Steps, nil) - 1
				if child.Wait > 0 {
					expanded++
				}
			} else if responseEffect(step.Action) == "" {
				return 0, false
			}
			key := [2]string{"error/" + errorBranch, name}
			if actions[key] || actions[[2]string{"error/", name}] || duration < 1 || duration > 60 || expanded > maxExpandedPlaybookSteps {
				return 0, false
			}
			if errorBranch == "merge" {
				for _, branch := range []string{"if", "else", "case1", "case2", "case3", "default"} {
					if actions[[2]string{"error/" + branch, name}] {
						return 0, false
					}
				}
			}
			actions[key] = true
			errorPath = true
			longest = max(longest, duration)
			continue
		}
		if errorPath || step.ErrorBranch != "" {
			return 0, false
		}
		if branching {
			branchCounts[step.Branch]++
			order := pathOrder[step.Branch]
			condition := order < pathOrder[fallback] && branchCounts[step.Branch] == 1
			hasFilter := step.Status != "" || step.Severity != ""
			if order == 0 || order < previousPath || (step.Branch == "merge" && branchCounts[fallback] == 0) ||
				condition != hasFilter {
				return 0, false
			}
			previousPath = order
		} else if step.Branch != "" {
			return 0, false
		}
		if !validPlaybookCondition(step) {
			return 0, false
		}
		if step.Action == "wait" {
			continue
		}
		duration := step.Minutes
		effects := map[string]bool{}
		if child := step.SubWorkflow; step.Action == "sub_workflow" && child != nil {
			if step.Minutes != 0 || step.Retries != 0 {
				return 0, false
			}
			duration = child.Minutes
			expanded += playbookFootprint(child.Steps, effects) - 1
			if child.Wait > 0 {
				expanded++
			}
		} else if responseEffect(step.Action) != "" {
			effects[step.Action] = true
		}
		actionCounts[step.Branch]++
		if expanded > maxExpandedPlaybookSteps || step.Delay != 0 || duration < 1 || duration > 60 || len(effects) == 0 || actionCounts[step.Branch] > 2 {
			return 0, false
		}
		for effect := range effects {
			key := [2]string{step.Branch, effect}
			if actions[key] || (step.Branch == "merge" && branchActions[effect]) {
				return 0, false
			}
			actions[key] = true
			if step.Branch != "merge" {
				branchActions[effect] = true
			}
		}
		longest = max(longest, duration)
	}
	for branch := range branchCounts {
		if actionCounts[branch] == 0 {
			return 0, false
		}
	}
	return longest, longest > 0 && !conditionalErrorBranch(errorBranch) && (!branching || (branchCounts[fallback] > 0 && (!switching || branchCounts["case2"] > 0)))
}

func conditionalErrorBranch(branch string) bool {
	return branch == "if" || branch == "case1" || branch == "case2" || branch == "case3"
}

func errorBranchFollows(previous, next string) bool {
	switch previous {
	case "":
		return next == "if" || next == "case1"
	case "if":
		return next == "else"
	case "case1":
		return next == "case2"
	case "case2":
		return next == "case3" || next == "default"
	case "case3":
		return next == "default"
	case "else", "default":
		return next == "merge"
	default:
		return false
	}
}

func validPlaybookCondition(step playbookStep) bool {
	return slices.Contains([]string{"", "open", "investigating", "confirmed", "benign"}, step.Status) &&
		slices.Contains([]string{"", "low", "medium", "high", "critical"}, step.Severity)
}

const responseWorkerActor = "system:response-worker"

func finishCaseSteps(steps []playbookStepPreview) {
	for i := range steps {
		switch steps[i].Result {
		case "":
			steps[i].Result = "not_run"
		case "waiting", "retrying":
			steps[i].Result = "cancelled"
		}
	}
}

func rollbackCaseSteps(ctx context.Context, tx pgx.Tx, tenant string, run responseRun) error {
	if _, err := tx.Exec(ctx, `UPDATE omnitrix.responses SET state='rolled_back'
		WHERE tenant=$1 AND parent_run=$2 AND state='active'`, tenant, run.ID); err != nil {
		return err
	}
	for i := range run.Steps {
		if run.Steps[i].Result == "applied" {
			run.Steps[i].Result = "rolled_back"
		}
	}
	return nil
}

// Lock the case before the run, as the approval and rollback handlers do.
// A lost worker connection rolls back the entire attempt, leaving the run queued.
func (s server) executeQueuedResponse(ctx context.Context, tenant string) (bool, error) {
	processed := false
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var caseID, runID string
		var revision int
		err := tx.QueryRow(ctx, `SELECT c.id::text,c.revision,r.id::text
			FROM omnitrix.responses r JOIN omnitrix.cases c ON (c.tenant,c.id)=(r.tenant,r.case_id)
			WHERE r.tenant=$1 AND r.state IN ('queued','waiting')
              AND coalesce(r.resume_at,r.queued_at)<=statement_timestamp()
            ORDER BY coalesce(r.resume_at,r.queued_at),r.id LIMIT 1 FOR UPDATE OF c SKIP LOCKED`, tenant).Scan(&caseID, &revision, &runID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var timedOut bool
		run, err := scanResponse(tx.QueryRow(ctx, `SELECT `+responseFields+`,
			coalesce(resume_at,queued_at) <= statement_timestamp()-interval '5 minutes'
			FROM omnitrix.responses WHERE tenant=$1 AND id=$2 AND state IN ('queued','waiting')
             AND coalesce(resume_at,queued_at)<=statement_timestamp() FOR UPDATE`,
			tenant, runID), &timedOut)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		processed = true
		now := time.Now()
		state, action, failure := "failed", "failed", ""
		delay := 0
		switch {
		case timedOut:
			failure = "queue_timeout"
		case run.Revision != revision || !supportedResponseVersion(run.Version):
			failure = "case_changed"
		case run.Reviewer == nil ||
			!s.config.access(run.Requester, tenant, now).permits(responseRequest) ||
			!s.config.access(*run.Reviewer, tenant, now).permits(responseReview):
			failure = "access_changed"
		default:
			if run.State == "waiting" {
				if err := logResponse(ctx, tx, tenant, responseWorkerActor, "resumed", caseID, run); err != nil {
					return err
				}
			}
			for i := range run.Steps {
				if run.Steps[i].Result == "waiting" {
					run.Steps[i].Result = "waited"
				}
			}
			state, delay, err = executeCaseSteps(ctx, tx, tenant, caseID, run)
			if state == "active" {
				action = "executed"
				if slices.ContainsFunc(run.Steps, func(step playbookStepPreview) bool { return step.onFailure() && step.Result == "applied" }) {
					action = "error_path_executed"
				}
			} else if state == "waiting" {
				action = "waiting"
				if slices.ContainsFunc(run.Steps, func(step playbookStepPreview) bool { return step.Result == "retrying" }) {
					action = "retry_scheduled"
				}
			}
			if err != nil {
				return err
			}
		}
		if failure != "" {
			if err := rollbackCaseSteps(ctx, tx, tenant, run); err != nil {
				return err
			}
		}
		if state != "waiting" {
			finishCaseSteps(run.Steps)
		}
		run, err = scanResponse(tx.QueryRow(ctx, `UPDATE omnitrix.responses SET state=$3,failure_code=$4,step_preview=$5,
			active_until=coalesce((SELECT max(child.active_until) FROM omnitrix.responses child
				WHERE child.tenant=$1 AND child.parent_run=$2 AND ($3<>'active' OR child.state='active')),
                CASE WHEN $3='active' THEN statement_timestamp() END),
            resume_at=CASE WHEN $6::int>0 THEN statement_timestamp()+$6::int*interval '1 second' ELSE resume_at END
			WHERE tenant=$1 AND id=$2 RETURNING `+responseFields, tenant, runID, state, failure, run.Steps, delay))
		if err != nil {
			return err
		}
		return logResponse(ctx, tx, tenant, responseWorkerActor, action, caseID, run)
	})
	return processed, err
}

func (step playbookStepPreview) errorHandler() bool {
	return step.OnError || (len(step.CallPath) == 0 && step.Branch == "error")
}

func (step playbookStepPreview) onFailure() bool {
	return step.errorHandler() || len(step.ErrorCalls) > 0
}

func auditCaseStep(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, index int, result string) error {
	step := &run.Steps[index]
	step.Result = result
	return audit(ctx, tx, tenant, responseWorkerActor, "response.step_"+result, run.ID, map[string]any{
		"case_id": caseID, "step": index + 1, "action": step.Action, "branch": step.Branch, "attempts": step.Attempts,
		"child_playbook_id": step.ChildID, "child_playbook_path": step.ChildPath, "call_path": step.CallPath,
		"on_error": step.onFailure(), "error_branch": step.ErrorBranch, "error_branch_path": step.ErrorBranchPath,
	})
}

type executionEntry struct {
	index int
	child *executionScope
}

type executionScope struct {
	start, end, depth int
	normal, recovery  []executionEntry
}

// Call paths describe a bounded tree in depth-first order. The same saved
// playbook can appear in different branches as independent invocations.
func buildExecutionScope(steps []playbookStepPreview, start, end, depth int) executionScope {
	scope := executionScope{start: start, end: end, depth: depth}
	for i := start; i < end; {
		step := steps[i]
		entry := executionEntry{index: i}
		next := i + 1
		onError := step.errorHandler()
		if len(step.CallPath) > depth {
			prefix := step.CallPath[:depth+1]
			for next < end && len(steps[next].CallPath) > depth && slices.Equal(steps[next].CallPath[:depth+1], prefix) {
				next++
			}
			child := buildExecutionScope(steps, i, next, depth+1)
			entry.child = &child
			onError = slices.Contains(step.ErrorCalls, depth+1)
		}
		if onError {
			scope.recovery = append(scope.recovery, entry)
		} else {
			scope.normal = append(scope.normal, entry)
		}
		i = next
	}
	return scope
}

func executeCaseSteps(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun) (string, int, error) {
	scope := buildExecutionScope(run.Steps, 0, len(run.Steps), 0)
	succeeded, delay, err := executeScope(ctx, tx, tenant, caseID, run, scope)
	switch {
	case err != nil:
		return "", 0, err
	case delay > 0:
		return "waiting", delay, nil
	case succeeded:
		return "active", 0, nil
	default:
		return "failed", 0, nil
	}
}

func executeScope(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, scope executionScope) (bool, int, error) {
	if scope.start == scope.end {
		return true, 0, nil
	}
	first := &run.Steps[scope.start]
	recovering := slices.Contains(first.RecoveryDepths, scope.depth)
	if !recovering {
		// A previously approved run may already be paused in a legacy Error path.
		for _, entry := range scope.recovery {
			if entry.child != nil {
				continue
			}
			switch run.Steps[entry.index].Result {
			case "applied", "waiting", "waited", "retrying":
				recovering = true
			}
		}
	}
	if !recovering {
		succeeded, delay, err := executeLane(ctx, tx, tenant, caseID, run, scope.normal, false)
		if err != nil || delay > 0 || succeeded {
			return succeeded, delay, err
		}
		if err := rollbackExecutionScope(ctx, tx, tenant, caseID, run, scope); err != nil {
			return false, 0, err
		}
		for _, entry := range scope.normal {
			end := entry.index + 1
			if entry.child != nil {
				end = entry.child.end
			}
			markUnrun(run.Steps[entry.index:end])
		}
		first.RecoveryDepths = append(first.RecoveryDepths, scope.depth)
	}
	if len(scope.recovery) > 0 {
		succeeded, delay, err := executeLane(ctx, tx, tenant, caseID, run, scope.recovery, true)
		if err != nil || delay > 0 {
			return false, delay, err
		}
		if succeeded && slices.ContainsFunc(run.Steps[scope.start:scope.end], func(step playbookStepPreview) bool {
			return step.Result == "applied"
		}) {
			return true, 0, nil
		}
		if err := rollbackExecutionScope(ctx, tx, tenant, caseID, run, scope); err != nil {
			return false, 0, err
		}
	}
	markUnrun(run.Steps[scope.start:scope.end])
	return false, 0, nil
}

func executeLane(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, lane []executionEntry, recovery bool) (bool, int, error) {
	for _, entry := range lane {
		if run.Steps[entry.index].SkipRecovery {
			end := entry.index + 1
			if entry.child != nil {
				end = entry.child.end
			}
			for i := entry.index; i < end; i++ {
				if run.Steps[i].Result == "" {
					if err := auditCaseStep(ctx, tx, tenant, caseID, run, i, "skipped"); err != nil {
						return false, 0, err
					}
				}
			}
			continue
		}
		if entry.child != nil {
			succeeded, delay, err := executeScope(ctx, tx, tenant, caseID, run, *entry.child)
			if err != nil || delay > 0 || !succeeded {
				return succeeded, delay, err
			}
			continue
		}
		step := &run.Steps[entry.index]
		switch step.Result {
		case "conflict":
			return false, 0, nil
		case "", "retrying":
		default:
			continue
		}
		if !recovery && !step.Matches && !step.ErrorMatch {
			if err := auditCaseStep(ctx, tx, tenant, caseID, run, entry.index, "skipped"); err != nil {
				return false, 0, err
			}
			continue
		}
		if step.Action == "wait" {
			return false, step.Delay, auditCaseStep(ctx, tx, tenant, caseID, run, entry.index, "waiting")
		}
		delay, err := attemptCaseAction(ctx, tx, tenant, caseID, run, entry.index)
		if err != nil || delay > 0 || step.Result == "conflict" {
			return false, delay, err
		}
	}
	return true, 0, nil
}

func markUnrun(steps []playbookStepPreview) {
	for i := range steps {
		if steps[i].Result == "" {
			steps[i].Result = "not_run"
		}
	}
}

func rollbackExecutionScope(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, scope executionScope) error {
	var applied []int
	for i := scope.start; i < scope.end; i++ {
		if run.Steps[i].Result == "applied" {
			applied = append(applied, i)
		}
	}
	return rollbackFailedActions(ctx, tx, tenant, caseID, run, applied, scope.depth == 0)
}

func attemptCaseAction(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, index int) (int, error) {
	step := &run.Steps[index]
	effect, err := applyCaseStep(ctx, tx, tenant, caseID, run, *step)
	if err != nil {
		return 0, err
	}
	if step.Retries > 0 {
		step.Attempts++
	}
	if effect != "" {
		step.EffectID = effect
		return 0, auditCaseStep(ctx, tx, tenant, caseID, run, index, "applied")
	}
	if step.Retries > 0 && step.Attempts <= step.Retries {
		return step.Backoff << (step.Attempts - 1), auditCaseStep(ctx, tx, tenant, caseID, run, index, "retrying")
	}
	return 0, auditCaseStep(ctx, tx, tenant, caseID, run, index, "conflict")
}

func rollbackFailedActions(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, applied []int, root bool) error {
	if root {
		// Older approved runs can have active effects without stored effect IDs.
		if err := rollbackCaseSteps(ctx, tx, tenant, run); err != nil {
			return err
		}
	} else if len(applied) > 0 {
		effects := make([]string, 0, len(applied))
		for _, index := range applied {
			if id := run.Steps[index].EffectID; id != "" {
				effects = append(effects, id)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.responses SET state='rolled_back'
   WHERE tenant=$1 AND parent_run=$2 AND id=ANY($3::uuid[]) AND state='active'`, tenant, run.ID, effects); err != nil {
			return err
		}
	}
	for _, index := range applied {
		if err := auditCaseStep(ctx, tx, tenant, caseID, run, index, "rolled_back"); err != nil {
			return err
		}
	}
	return nil
}

func applyCaseStep(ctx context.Context, tx pgx.Tx, tenant, caseID string, run responseRun, step playbookStepPreview) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO omnitrix.responses
      (tenant,case_id,playbook,version,case_revision,duration_minutes,requester,reviewer,state,reason,active_until,parent_run)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active',$9,statement_timestamp()+$6::int*interval '1 minute',$10)
      ON CONFLICT (tenant,case_id,playbook) WHERE state IN ('pending','active') AND playbook<>'sequence' DO NOTHING
      RETURNING id::text`,
		tenant, caseID, step.Action, run.Version, run.Revision, step.Minutes, run.Requester, run.Reviewer, run.Reason, run.ID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func canSubmitSequence(run responseRun) bool {
	return run.Playbook != "sequence" || hasMatchingPlaybookAction(run.Steps)
}

func hasMatchingPlaybookAction(steps []playbookStepPreview) bool {
	return slices.ContainsFunc(steps, func(step playbookStepPreview) bool {
		return step.Matches && step.Action != "wait" && !step.onFailure()
	})
}
