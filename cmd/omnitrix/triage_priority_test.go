package main

import (
	"testing"
	"time"
)

func TestTriagePriority(t *testing.T) {
	now := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	due := now.Add(time.Hour)
	later := due.Add(time.Second)
	for _, tc := range []struct {
		name   string
		level  string
		linked *linkedCaseTriage
		want   int
	}{
		{"unlinked alert", "medium", nil, 40},
		{"due within one hour", "high", &linkedCaseTriage{Status: "open", Deadline: &due}, 70},
		{"outside urgent window", "high", &linkedCaseTriage{Status: "open", Deadline: &later}, 60},
		{"overdue and prioritized", "critical", &linkedCaseTriage{Status: "investigating", Deadline: &now, Priority: true}, 100},
		{"closed case", "critical", &linkedCaseTriage{Status: "benign", Deadline: &now, Priority: true}, 80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priority := scoreTriage(tc.level, tc.linked, now)
			total := 0
			for _, factor := range priority.Factors {
				total += factor.Points
			}
			if priority.Score != tc.want || total != priority.Score {
				t.Fatalf("got %+v, want score %d equal to sum of factors", priority, tc.want)
			}
		})
	}
}
