package sentinelone

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

const cloudPath = "/web/api/v2.1/cloud-detection/alerts"

type CloudEvidence struct {
	AccountID string    `json:"account_id"`
	SiteID    string    `json:"site_id"`
	ID        string    `json:"alert_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Created   time.Time `json:"created_at"`
	Updated   time.Time `json:"updated_at"`
}

func cloudSeverity(name string) string {
	switch strings.ToLower(name) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(name)
	default:
		return "unknown"
	}
}

func (e CloudEvidence) Valid() bool {
	return ID.MatchString(e.AccountID) && ID.MatchString(e.SiteID) && ID.MatchString(e.ID) &&
		textValid(e.Title, 512) && textValid(e.Status, 64) && e.Severity == cloudSeverity(e.Severity) &&
		e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created) && e.Updated.UnixMilli() <= 253402300799999
}

func (e CloudEvidence) AlertSeverity() string {
	if e.Severity == "unknown" {
		return "medium"
	}
	return e.Severity
}

func (e CloudEvidence) Activity() int {
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}

type cloudAlert struct {
	AgentDetectionInfo struct{ SiteID, AccountID string }
	AlertInfo          struct {
		AlertID, IncidentStatus string
		CreatedAt, UpdatedAt    time.Time
	}
	RuleInfo struct{ Name, Severity string }
}

func CollectCloud(ctx context.Context, c Connector, siteID, dir string, now time.Time) error {
	if !ID.MatchString(c.AccountID) || !ID.MatchString(siteID) {
		return collector.PollFailure{Code: "sentinelone_scope"}
	}
	poll := func(ctx context.Context, from, to time.Time) error {
		q := url.Values{"accountIds": {c.AccountID}, "siteIds": {siteID},
			"createdAt__gte": {from.Format(time.RFC3339)}, "createdAt__lt": {to.Format(time.RFC3339)},
			"limit": {strconv.Itoa(pageSize)}}
		return pollPages(ctx, c, cloudPath, q, func(item cloudAlert) (collector.Record[CloudEvidence], error) {
			var zero collector.Record[CloudEvidence]
			agent, info := item.AgentDetectionInfo, item.AlertInfo
			if agent.SiteID != siteID || (agent.AccountID != "" && agent.AccountID != c.AccountID) {
				return zero, collector.PollFailure{Code: "sentinelone_scope"}
			}
			title, status := item.RuleInfo.Name, strings.ToLower(info.IncidentStatus)
			if !textValid(title, 512) {
				title = "SentinelOne Cloud Detection alert"
			}
			if !textValid(status, 64) {
				status = "unknown"
			}
			updated := info.UpdatedAt
			if updated.IsZero() {
				updated = info.CreatedAt
			}
			e := CloudEvidence{AccountID: c.AccountID, SiteID: siteID, ID: info.AlertID, Title: title, Severity: cloudSeverity(item.RuleInfo.Severity),
				Status: status, Created: info.CreatedAt.UTC(), Updated: updated.UTC()}
			if !e.Valid() {
				return zero, collector.PollFailure{Code: "sentinelone_response"}
			}
			data, _ := json.Marshal(e)
			return collector.Record[CloudEvidence]{ID: fmt.Sprintf("sentinelone-cloud-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
				"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(),
				"status_id": 0, "message": e.Title, "sentinelone_cloud_alert": e,
			}}, nil
		}, func(e CloudEvidence) bool {
			return !e.Created.Before(from) && e.Created.Before(to)
		})
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "sentinelone-cloud", Scope: c.Origin.String() + "\x00" + c.AccountID + "\x00" + siteID,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, poll)
}
