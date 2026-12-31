package main

import (
	"errors"
	"slices"
	"testing"
)

func TestPlaybookRetriesAndErrorPath(t *testing.T) {
	steps := []playbookStep{
		{Action: "hold_disposition", Minutes: 5, Retries: 3, Backoff: 10},
		{Action: "handoff_review", Minutes: 8, Branch: "error"},
	}
	if duration, ok := validatedSteps(steps); !ok || duration != 8 {
		t.Fatalf("retry workflow rejected: %d %v", duration, ok)
	}
	preview := evaluateSteps(steps, "open", "high")
	if !preview[0].Matches || preview[1].Matches {
		t.Fatalf("the error path was selected on a normal run: %+v", preview)
	}
	for _, invalid := range [][]playbookStep{
		{steps[1], steps[0]},
		{steps[1]},
		{{Action: "hold_disposition", Minutes: 5, Retries: 4, Backoff: 10}},
		{{Action: "hold_disposition", Minutes: 5, Retries: 1}},
		{{Action: "wait", Delay: 10, Retries: 1, Backoff: 10}, steps[0]},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid retry workflow: %+v", invalid)
		}
	}
}

func TestInlineWaitValidation(t *testing.T) {
	steps := []playbookStep{
		{Action: "hold_disposition", Minutes: 5, Status: "open", Branch: "if"},
		{Action: "wait", Delay: 12, Branch: "if"},
		{Action: "hold_disposition", Minutes: 5, Branch: "else"},
		{Action: "wait", Delay: 20, Branch: "merge"},
		{Action: "priority_review", Minutes: 8, Branch: "merge"},
	}
	if duration, ok := validatedSteps(steps); !ok || duration != 8 {
		t.Fatalf("inline waits changed action duration or failed validation: %d %v", duration, ok)
	}
	got := evaluateSteps(steps, "investigating", "high")
	if got[1].Matches || !got[2].Matches || !got[3].Matches || !got[4].Matches {
		t.Fatalf("wait from the inactive path was selected: %+v", got)
	}
	for _, invalid := range [][]playbookStep{
		{steps[0], {Action: "wait", Delay: 3601, Branch: "if"}, steps[2]},
		{steps[0], steps[2], steps[3]},
		{{Action: "wait", Delay: 10}},
		{{Action: "priority_review", Minutes: 8, Delay: 10}},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid inline wait: %+v", invalid)
		}
	}
}

func TestPlaybookSwitch(t *testing.T) {
	steps := []playbookStep{
		{Action: "hold_disposition", Minutes: 5, Status: "open", Branch: "case1"},
		{Action: "hold_disposition", Minutes: 6, Severity: "high", Branch: "case2"},
		{Action: "hold_disposition", Minutes: 7, Status: "confirmed", Branch: "case3"},
		{Action: "hold_disposition", Minutes: 8, Branch: "default"},
		{Action: "priority_review", Minutes: 9, Branch: "merge"},
	}
	if _, ok := validatedSteps(steps); !ok {
		t.Fatal("valid Switch rejected")
	}
	for _, fixture := range []struct{ status, severity, path string }{
		{"open", "high", "case1"}, {"investigating", "high", "case2"}, {"confirmed", "low", "case3"}, {"benign", "low", "default"},
	} {
		for _, step := range evaluateSteps(steps, fixture.status, fixture.severity) {
			if step.Matches != (step.Branch == fixture.path || step.Branch == "merge") {
				t.Fatalf("wrong result for %+v: %+v", fixture, step)
			}
		}
	}
	for _, invalid := range [][]playbookStep{
		{steps[0], steps[2], steps[3]}, {steps[0], steps[1], steps[4]}, {steps[0], steps[1], steps[3], steps[2]},
		{steps[0], {Action: "hold_disposition", Minutes: 6, Branch: "case2"}, steps[3]},
		{steps[0], steps[1], {Action: "hold_disposition", Minutes: 8, Severity: "high", Branch: "default"}},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid Switch: %+v", invalid)
		}
	}
}

func TestPlaybookMerge(t *testing.T) {
	steps := []playbookStep{
		{Action: "hold_disposition", Minutes: 5, Status: "open", Branch: "if"},
		{Action: "hold_disposition", Minutes: 10, Branch: "else"},
		{Action: "handoff_review", Minutes: 12, Branch: "merge"},
		{Action: "priority_review", Minutes: 15, Branch: "merge"},
	}
	if duration, ok := validatedSteps(steps); !ok || duration != 15 {
		t.Fatalf("valid shared follow-ups rejected: %d %v", duration, ok)
	}
	for _, status := range []string{"open", "investigating"} {
		result := evaluateSteps(steps, status, "high")
		if result[0].Matches != (status == "open") || result[1].Matches == result[0].Matches ||
			!result[2].Matches || !result[3].Matches {
			t.Fatalf("wrong branch or shared steps for %s: %+v", status, result)
		}
	}
	for _, invalid := range [][]playbookStep{
		{steps[0], steps[2], steps[1]},
		{steps[0], steps[1], {Action: "hold_disposition", Minutes: 12, Branch: "merge"}},
		{steps[0], steps[1], {Action: "handoff_review", Minutes: 12, Severity: "high", Branch: "merge"}},
		{steps[0], steps[2]},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid merge: %+v", invalid)
		}
	}
}

func TestPlaybookBranches(t *testing.T) {
	steps := []playbookStep{
		{Action: "hold_disposition", Minutes: 5, Status: "open", Severity: "high", Branch: "if"},
		{Action: "priority_review", Minutes: 7, Branch: "if"},
		{Action: "priority_review", Minutes: 10, Branch: "else"},
		{Action: "hold_disposition", Minutes: 8, Branch: "else"},
	}
	if duration, ok := validatedSteps(steps); !ok || duration != 10 {
		t.Fatalf("valid if/else rejected: %d, %v", duration, ok)
	}
	for _, test := range []struct {
		status, severity string
		match            bool
	}{
		{"open", "high", true},
		{"open", "low", false},
		{"investigating", "high", false},
	} {
		result := evaluateSteps(steps, test.status, test.severity)
		for i, step := range result {
			if expected := (i < 2) == test.match; step.Matches != expected {
				t.Fatalf("%s/%s: wrong branch selected for step %d: %+v", test.status, test.severity, i+1, result)
			}
		}
	}
	for _, invalid := range [][]playbookStep{
		steps[:1],
		{steps[2], steps[0]},
		{{Action: "hold_disposition", Minutes: 5, Branch: "if"}, steps[2]},
		{steps[0], {Action: "priority_review", Minutes: 10, Status: "open", Branch: "else"}},
		{steps[0], {Action: "hold_disposition", Minutes: 10, Branch: "if"}, steps[2]},
		{steps[0], steps[2], steps[1]},
		{steps[0], {Action: "priority_review", Minutes: 10, Status: "open", Branch: "if"}, steps[2]},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid if/else: %+v", invalid)
		}
	}
	if _, ok := validatedSteps([]playbookStep{steps[0], steps[2]}); !ok {
		t.Fatal("existing two-step branching playbook no longer validates")
	}
	linear := []playbookStep{{Action: "hold_disposition", Minutes: 5}, {Action: "priority_review", Minutes: 10}}
	result := evaluateSteps(linear, "open", "high")
	if !result[0].Matches || !result[1].Matches {
		t.Fatal("existing sequence no longer matches both steps")
	}
}

func TestSubWorkflowPreview(t *testing.T) {
	child := &playbookChild{
		Title: "Choose review", Minutes: 10, Wait: 5,
		Steps: []playbookStep{
			{Action: "priority_review", Minutes: 10, Branch: "if", Status: "open"},
			{Action: "handoff_review", Minutes: 2, Branch: "else"},
		},
	}
	reuse := playbookStep{Action: "sub_workflow", SubWorkflowID: "child", SubWorkflow: child}
	steps := []playbookStep{{Action: "hold_disposition", Minutes: 3}, reuse}
	if duration, ok := validatedSteps(steps); !ok || duration != 10 {
		t.Fatalf("unexpected validation: %d, %t", duration, ok)
	}
	for _, tc := range []struct {
		status string
		match  int
	}{
		{"open", 2},
		{"investigating", 3},
	} {
		result := evaluateSteps(steps, tc.status, "high")
		if len(result) != 4 || !result[0].Matches || !result[1].Matches || result[1].Delay != 5 {
			t.Fatalf("parent and child wait for %s: %+v", tc.status, result)
		}
		for i, step := range result[2:] {
			if step.Matches != (i+2 == tc.match) || step.ChildID != "child" || step.ChildTitle != child.Title || step.Branch != "" {
				t.Fatalf("child selection for %s: %+v", tc.status, step)
			}
		}
	}
	reuse.Status = "benign"
	result := evaluateSteps([]playbookStep{reuse}, "open", "high")
	if hasMatchingPlaybookAction(result) || result[0].Matches {
		t.Fatalf("unmatched sub-workflow must skip both its wait and actions: %+v", result)
	}
	child.Steps = []playbookStep{{Action: "priority_review", Minutes: 10, Severity: "low"}}
	result = evaluateSteps(steps, "open", "high")
	if !result[0].Matches || result[1].Matches || result[2].Matches {
		t.Fatalf("child without a matched action must skip its wait: %+v", result)
	}
}

func TestNestedSubWorkflowReferences(t *testing.T) {
	const first = "10000000-0000-4000-8000-000000000000"
	const second = "20000000-0000-4000-8000-000000000000"
	const third = "30000000-0000-4000-8000-000000000000"
	const fourth = "40000000-0000-4000-8000-000000000000"
	const fifth = "50000000-0000-4000-8000-000000000000"

	call := func(id string) playbookStep { return playbookStep{Action: "sub_workflow", SubWorkflowID: id} }
	calls := func(id string) authoredPlaybook {
		return authoredPlaybook{Action: "sequence", Steps: []playbookStep{call(id)}}
	}
	action := authoredPlaybook{Title: "Review", Action: "priority_review", Minutes: 5}
	check := func(definitions map[string]authoredPlaybook, steps []playbookStep, want error) {
		t.Helper()
		err := resolveSubWorkflows(steps, func(id string) (authoredPlaybook, error) {
			item, exists := definitions[id]
			if !exists {
				return item, errSubWorkflow
			}
			return item, nil
		})
		if !errors.Is(err, want) {
			t.Fatalf("resolution returned %v, want %v", err, want)
		}
	}

	check(map[string]authoredPlaybook{first: calls(first)}, []playbookStep{call(first)}, errSubWorkflowCycle)
	check(map[string]authoredPlaybook{first: calls(second), second: calls(third), third: calls(first)}, []playbookStep{call(first)}, errSubWorkflowCycle)
	check(map[string]authoredPlaybook{first: calls(second)}, []playbookStep{call(first)}, errSubWorkflow)
	check(map[string]authoredPlaybook{first: calls(second), second: calls(third), third: calls(fourth), fourth: calls(fifth), fifth: action},
		[]playbookStep{call(first)}, errSubWorkflowDepth)

	// A repeated reference on separate branches is valid and matches once.
	steps := []playbookStep{call(first), call(first)}
	steps[0].Branch, steps[0].Status = "if", "open"
	steps[1].Branch = "else"
	check(map[string]authoredPlaybook{first: calls(second), second: calls(third), third: calls(fourth), fourth: action}, steps, nil)
	if _, ok := validatedSteps(steps); !ok {
		t.Fatal("reuse on separate branches was rejected")
	}
	preview := evaluateSteps(steps, "open", "medium")
	if len(preview) != 2 || !preview[0].Matches || preview[1].Matches {
		t.Fatalf("expected one matching branch, got %+v", preview)
	}
	path := preview[0].ChildPath
	if len(path) != 4 || path[0].ID != first || path[3].ID != fourth || preview[0].ChildID != fourth {
		t.Fatalf("incorrect playbook ancestry: %+v", path)
	}
}

func TestNestedErrorPathPreview(t *testing.T) {
	const childID = "10000000-0000-4000-8000-000000000000"
	steps := []playbookStep{
		{Action: "sub_workflow", SubWorkflowID: childID, Branch: "if", Severity: "high"},
		{Action: "sub_workflow", SubWorkflowID: childID, Branch: "else"},
	}
	err := resolveSubWorkflows(steps, func(string) (authoredPlaybook, error) {
		return authoredPlaybook{Action: "sequence", Steps: []playbookStep{
			{Action: "priority_review", Minutes: 5, Status: "open"},
			{Action: "handoff_review", Minutes: 5, Branch: "error"},
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := validatedSteps(steps); !ok {
		t.Fatal("child error path was rejected")
	}
	preview := evaluateSteps(steps, "open", "high")
	if len(preview) != 4 || !preview[0].Matches || preview[2].Matches ||
		!preview[1].errorHandler() || !preview[3].errorHandler() || preview[1].Matches || preview[3].Matches {
		t.Fatalf("unexpected nested Error paths: %+v", preview)
	}
	if len(preview[1].CallPath) != 1 || len(preview[3].CallPath) != 1 ||
		preview[1].CallPath[0] == preview[3].CallPath[0] {
		t.Fatalf("reused playbooks must have distinct invocation scopes: %+v", preview)
	}
	if hasMatchingPlaybookAction(evaluateSteps(steps, "benign", "high")) {
		t.Fatal("an Error path alone must not be enough to request approval")
	}
}

func TestNestedErrorBranches(t *testing.T) {
	normal := playbookStep{Action: "priority_review", Minutes: 5}
	match := playbookStep{Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "if", Status: "open"}
	fallback := playbookStep{Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "else"}
	shared := playbookStep{Action: "priority_review", Minutes: 5, Branch: "error", ErrorBranch: "merge"}
	for _, invalid := range [][]playbookStep{
		{normal, match},
		{normal, fallback},
		{normal, match, fallback, match},
		{normal, shared},
		{normal, match, shared},
		{normal, match, fallback, shared, fallback},
		{normal, match, fallback, {Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "merge"}},
		{normal, match, {Action: "wait", Delay: 5, Branch: "error", ErrorBranch: "if"}, fallback},
		{normal, match, {Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "else", Status: "benign"}},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted an invalid Error split: %+v", invalid)
		}
	}
	const middleID = "10000000-0000-4000-8000-000000000001"
	const leafID = "10000000-0000-4000-8000-000000000002"
	const recoveryID = "10000000-0000-4000-8000-000000000003"
	recoveryCall := playbookStep{Action: "sub_workflow", SubWorkflowID: recoveryID, Branch: "error", ErrorBranch: "if", Status: "open"}
	root := []playbookStep{{Action: "sub_workflow", SubWorkflowID: middleID}}
	definitions := map[string][]playbookStep{
		middleID:   {{Action: "sub_workflow", SubWorkflowID: leafID}},
		leafID:     {normal, recoveryCall, fallback, shared},
		recoveryID: {{Action: "hold_disposition", Minutes: 5}, {Action: "handoff_review", Minutes: 5, Branch: "error"}},
	}
	if err := resolveSubWorkflows(root, func(id string) (authoredPlaybook, error) {
		return authoredPlaybook{Action: "sequence", Steps: definitions[id]}, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"open", "investigating"} {
		preview := evaluateSteps(root, status, "high")
		skipsIf := status != "open"
		if len(preview) != 5 || versionForSteps(preview) != recoveryBranchResponseVersion ||
			!preview[0].Matches || preview[1].SkipRecovery != skipsIf || preview[2].SkipRecovery != skipsIf ||
			preview[3].SkipRecovery == skipsIf || preview[1].ErrorMatch == skipsIf ||
			preview[4].SkipRecovery || !preview[4].errorHandler() || preview[4].ErrorBranch != "merge" {
			t.Fatalf("invalid approved snapshot for %s: %+v", status, preview)
		}
		if hasMatchingPlaybookAction(preview[1:]) {
			t.Fatal("Error actions cannot run on the normal path")
		}
	}
}

func TestNestedErrorSwitch(t *testing.T) {
	normal := playbookStep{Action: "priority_review", Minutes: 5}
	first := playbookStep{Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "case1", Status: "open", Severity: "medium"}
	second := playbookStep{Action: "handoff_review", Minutes: 6, Branch: "error", ErrorBranch: "case2", Status: "open", Retries: 2, Backoff: 7}
	third := playbookStep{Action: "handoff_review", Minutes: 7, Branch: "error", ErrorBranch: "case3", Status: "confirmed"}
	fallback := playbookStep{Action: "handoff_review", Minutes: 8, Branch: "error", ErrorBranch: "default"}
	merge := playbookStep{Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "merge", Retries: 3, Backoff: 11}
	firstWait := playbookStep{Action: "wait", Delay: 5, Branch: "error", ErrorBranch: "case1", Status: first.Status, Severity: first.Severity}
	mergeWait := playbookStep{Action: "wait", Delay: 5, Branch: "error", ErrorBranch: "merge"}
	for _, invalid := range [][]playbookStep{
		{normal, first, fallback},
		{normal, first, second, merge},
		{normal, first, second, fallback, third},
		{normal, first, second, third, fallback, {Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "merge"}},
		{normal, first, second, {Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "default", Status: "benign"}},
		{normal, firstWait, second, fallback, merge},
		{normal, first, second, fallback, mergeWait},
		{normal, firstWait, first, second, fallback, merge},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted an invalid Error Switch: %+v", invalid)
		}
	}
	if _, ok := validatedSteps([]playbookStep{normal, first, second, fallback, merge}); !ok {
		t.Fatal("Error Switch with two conditions and Default must be valid")
	}
	invalidSecond, invalidMerge := second, merge
	invalidSecond.Backoff, invalidMerge.Retries = 0, 4
	for _, invalid := range [][]playbookStep{{normal, first, invalidSecond, fallback, merge}, {normal, first, second, fallback, invalidMerge}} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid Error Switch retry settings: %+v", invalid)
		}
	}
	first.Status, first.Severity = "", ""
	root := []playbookStep{{Action: "sub_workflow", SubWorkflowID: "10000000-0000-4000-8000-000000000001"}}
	if err := resolveSubWorkflows(root, func(string) (authoredPlaybook, error) {
		return authoredPlaybook{Action: "sequence", Steps: []playbookStep{normal, firstWait, first, second, third, fallback, mergeWait, merge}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ status, severity, expected string }{
		{"open", "medium", "case1"},
		{"open", "high", "case2"},
		{"confirmed", "high", "case3"},
		{"investigating", "medium", "default"},
	} {
		preview := evaluateSteps(root, test.status, test.severity)
		for _, step := range preview[1:] {
			wantSkipped := step.ErrorBranch != test.expected && step.ErrorBranch != "merge"
			if step.SkipRecovery != wantSkipped || !step.errorHandler() || step.Matches {
				t.Fatalf("invalid Error Switch selection for %+v: %+v", test, step)
			}
			switch {
			case step.ErrorBranch == "case2":
				if step.Retries != 2 || step.Backoff != 7 {
					t.Fatalf("lost recovery lane retry policy: %+v", step)
				}
			case step.ErrorBranch == "merge" && step.Action != "wait":
				if step.Retries != 3 || step.Backoff != 11 {
					t.Fatalf("lost the Merge follow-up retry policy: %+v", step)
				}
			default:
				if step.Retries != 0 || step.Backoff != 0 {
					t.Fatalf("retry policy leaked onto a different action: %+v", step)
				}
			}
		}
	}
	for _, outerLane := range []string{"case2", "merge"} {
		t.Run("called from "+outerLane, func(t *testing.T) {
			callee := root[0]
			callee.Branch, callee.ErrorBranch = "error", outerLane
			if outerLane == "case2" {
				callee.Status = "open"
			}
			outer := []playbookStep{normal,
				{Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "case1", Status: "confirmed"},
				{Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "case2", Status: "open"},
				{Action: "handoff_review", Minutes: 5, Branch: "error", ErrorBranch: "default"},
			}
			if outerLane == "case2" {
				outer[2] = callee
			} else {
				outer = append(outer, callee)
			}
			if _, ok := validatedSteps(outer); !ok {
				t.Fatal("the child Switch must be valid in this Error lane")
			}
			preview := evaluateSteps(outer, "open", "medium")
			var found bool
			for _, step := range preview {
				if slices.Equal(step.ErrorBranchPath, []string{outerLane, "case1"}) {
					found = true
					if step.SkipRecovery || step.Matches || !step.OnError || !slices.Equal(step.ErrorCalls, []int{1}) {
						t.Fatalf("child recovery escaped its invocation: %+v", step)
					}
				}
			}
			if !found {
				t.Fatal("child Switch path missing from the approved preview")
			}
		})
	}
}

func TestOrderedErrorActions(t *testing.T) {
	normal := playbookStep{Action: "hold_disposition", Minutes: 5}
	first := playbookStep{Action: "handoff_review", Minutes: 3, Branch: "error"}
	second := playbookStep{Action: "priority_review", Minutes: 10, Branch: "error"}
	if duration, ok := validatedSteps([]playbookStep{normal, first, second}); !ok || duration != 10 {
		t.Fatalf("ordered Error path validation produced duration %d, valid %t", duration, ok)
	}
	for _, invalid := range [][]playbookStep{
		{normal, first, first},
		{normal, first, normal, second},
		{first, second},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid Error path: %+v", invalid)
		}
	}
}

func TestErrorActionRetryValidation(t *testing.T) {
	normal := playbookStep{Action: "hold_disposition", Minutes: 5}
	for _, tc := range []struct {
		retries, backoff int
		valid            bool
	}{
		{0, 0, true}, {1, 1, true}, {3, 300, true},
		{0, 1, false}, {1, 0, false}, {4, 3, false}, {1, 301, false}, {-1, 3, false},
	} {
		handler := playbookStep{Action: "priority_review", Minutes: 5, Branch: "error", Retries: tc.retries, Backoff: tc.backoff}
		if _, ok := validatedSteps([]playbookStep{normal, handler}); ok != tc.valid {
			t.Fatalf("retry settings %+v: validation got %t", tc, ok)
		}
	}
}

func TestErrorWaitPlacement(t *testing.T) {
	normal := playbookStep{Action: "hold_disposition", Minutes: 5}
	first := playbookStep{Action: "handoff_review", Minutes: 3, Branch: "error"}
	second := playbookStep{Action: "priority_review", Minutes: 8, Branch: "error"}
	pause := playbookStep{Action: "wait", Delay: 12, Branch: "error"}
	steps := []playbookStep{normal, first, pause, second}
	if _, ok := validatedSteps(steps); !ok {
		t.Fatal("Error wait between actions was rejected")
	}
	preview := evaluateSteps(steps, "open", "high")
	if !preview[2].errorHandler() || preview[2].Matches || preview[2].Delay != pause.Delay {
		t.Fatalf("Wait must belong to the Error path: %+v", preview[2])
	}
	for _, invalid := range [][]playbookStep{
		{normal, pause, first, second},
		{normal, first, second, pause},
		{normal, first, {Action: "wait", Branch: "error"}, second},
		{normal, first, {Action: "wait", Delay: 5, Retries: 1, Backoff: 1, Branch: "error"}, second},
	} {
		if _, ok := validatedSteps(invalid); ok {
			t.Fatalf("accepted invalid Error wait: %+v", invalid)
		}
	}
}

func TestErrorSubWorkflowPlanningAndCycles(t *testing.T) {
	const childID = "10000000-0000-4000-8000-000000000000"
	const callerID = "20000000-0000-4000-8000-000000000000"
	call := playbookStep{Action: "sub_workflow", SubWorkflowID: childID, Branch: "error"}
	main := playbookStep{Action: "priority_review", Minutes: 4}
	steps := []playbookStep{main, call}
	load := func(string) (authoredPlaybook, error) {
		return authoredPlaybook{Action: "sequence", Steps: []playbookStep{
			{Action: "handoff_review", Minutes: 3},
			{Action: "hold_disposition", Minutes: 5, Branch: "error"},
		}}, nil
	}
	if err := resolveSubWorkflows(steps, load); err != nil {
		t.Fatal(err)
	}
	if duration, ok := validatedSteps(steps); !ok || duration != 5 {
		t.Fatalf("Error call validation: duration %d, valid %t", duration, ok)
	}
	preview := evaluateSteps(steps, "open", "medium")
	if len(preview) != 3 || !preview[0].Matches || !preview[1].ErrorMatch || preview[1].Matches ||
		preview[1].errorHandler() || !preview[2].errorHandler() || preview[2].ErrorMatch {
		t.Fatalf("unexpected approved Error call snapshot: %+v", preview)
	}
	plan := buildExecutionScope(preview, 0, len(preview), 0)
	if len(plan.normal) != 1 || len(plan.recovery) != 1 || plan.recovery[0].child == nil {
		t.Fatalf("Error call must be in the caller's recovery lane: %+v", plan)
	}
	nested := plan.recovery[0].child
	if len(nested.normal) != 1 || len(nested.recovery) != 1 {
		t.Fatalf("The callee must retain both its own lanes: %+v", nested)
	}
	err := resolveSubWorkflows([]playbookStep{main, call}, func(id string) (authoredPlaybook, error) {
		next := callerID
		if id == callerID {
			next = childID
		}
		return authoredPlaybook{Action: "sequence", Steps: []playbookStep{
			main, {Action: "sub_workflow", SubWorkflowID: next, Branch: "error"},
		}}, nil
	})
	if !errors.Is(err, errSubWorkflowCycle) {
		t.Fatalf("cycle using Error calls returned %v", err)
	}
}

func TestErrorSwitchSubWorkflowCycles(t *testing.T) {
	const switchID = "10000000-0000-4000-8000-000000000001"
	const calleeID = "10000000-0000-4000-8000-000000000002"
	call := playbookStep{Action: "sub_workflow", SubWorkflowID: calleeID, Branch: "error"}
	root := []playbookStep{{Action: "sub_workflow", SubWorkflowID: switchID}}
	switchSteps := []playbookStep{
		{Action: "priority_review", Minutes: 5},
		{Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "case1", Status: "open"},
		{Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "case2", Status: "investigating"},
		{Action: "hold_disposition", Minutes: 5, Branch: "error", ErrorBranch: "default"},
	}
	for _, branch := range []string{"case2", "default", "merge"} {
		t.Run(branch, func(t *testing.T) {
			steps := slices.Clone(switchSteps)
			call.ErrorBranch, call.Status = branch, ""
			switch branch {
			case "case2":
				call.Status = "investigating"
				steps[2] = call
			case "default":
				steps[3] = call
			case "merge":
				steps = append(steps, call)
			}
			load := func(id string) (authoredPlaybook, error) {
				if id == switchID {
					return authoredPlaybook{Action: "sequence", Steps: steps}, nil
				}
				return authoredPlaybook{Action: "sequence", Steps: []playbookStep{{Action: "sub_workflow", SubWorkflowID: switchID}}}, nil
			}
			if err := resolveSubWorkflows(root, load); !errors.Is(err, errSubWorkflowCycle) {
				t.Fatalf("cycle via Error Switch %s returned %v", branch, err)
			}
		})
	}
}
