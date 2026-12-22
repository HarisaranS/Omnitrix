package main

import "time"

const (
	triageLow        = 20
	triageMedium     = 40
	triageHigh       = 60
	triageCritical   = 80
	triageSoon       = 10
	triageOverdue    = 15
	triageReview     = 5
	triageSoonWindow = time.Hour
)

type priorityFactor struct {
	Label  string `json:"label"`
	Points int    `json:"points"`
}

type triagePriority struct {
	Score   int              `json:"score"`
	Factors []priorityFactor `json:"factors"`
}

type linkedCaseTriage struct {
	Status    string     `json:"status"`
	Owner     *string    `json:"assigned_to,omitempty"`
	Deadline  *time.Time `json:"sla_deadline,omitempty"`
	SLAStatus string     `json:"sla_status"`
	Priority  bool       `json:"-"`
}

func scoreTriage(severity string, linked *linkedCaseTriage, now time.Time) triagePriority {
	label, points := "Low severity", triageLow
	switch severity {
	case "medium":
		label, points = "Medium severity", triageMedium
	case "high":
		label, points = "High severity", triageHigh
	case "critical":
		label, points = "Critical severity", triageCritical
	}
	result := triagePriority{Score: points, Factors: []priorityFactor{{label, points}}}
	if linked == nil || (linked.Status != "open" && linked.Status != "investigating") {
		return result
	}
	add := func(label string, points int) {
		result.Score += points
		result.Factors = append(result.Factors, priorityFactor{label, points})
	}
	if linked.Deadline != nil {
		switch until := linked.Deadline.Sub(now); {
		case until <= 0:
			add("SLA overdue", triageOverdue)
		case until <= triageSoonWindow:
			add("SLA due within one hour", triageSoon)
		}
	}
	if linked.Priority {
		add("Priority review active", triageReview)
	}
	return result
}
