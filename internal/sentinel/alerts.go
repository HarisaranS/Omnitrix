package sentinel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
)

const alertPageLimit = 1000

type AlertEvidence struct {
	Workspace string    `json:"workspace"`
	ID        string    `json:"alert_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Generated time.Time `json:"generated_at"`
}

func alertText(s string, limit int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
}

func (e AlertEvidence) Valid() bool {
	return ValidWorkspace(e.Workspace) && e.Workspace == strings.ToLower(e.Workspace) &&
		alertText(e.ID, 256) && alertText(e.Title, 512) && alertText(e.Status, 64) &&
		slices.Contains([]string{"critical", "high", "medium", "low", "informational", "unknown"}, e.Severity) &&
		e.Generated.UnixMilli() > 0 && e.Generated.UnixMilli() <= 253402300799999
}

func (e AlertEvidence) AlertSeverity() string {
	switch e.Severity {
	case "informational":
		return "low"
	case "unknown":
		return "medium"
	default:
		return e.Severity
	}
}

type AlertConnector struct {
	Connector
	LogsAPI    *http.Client
	LogsOrigin *url.URL
}

func getJSON(ctx context.Context, client *http.Client, method, endpoint string, body []byte, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return collector.PollFailure{Code: "sentinel_alert_response"}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		var auth *oauth2.RetrieveError
		if errors.As(err, &auth) && auth.Response != nil {
			if auth.Response.StatusCode == 400 {
				return collector.PollFailure{Code: "sentinel_access"}
			}
			return responseError(auth.Response.StatusCode, auth.Response.Header.Get("Retry-After"))
		}
		return collector.PollFailure{Code: "sentinel_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return collector.PollFailure{Code: "sentinel_unavailable", Retry: true}
	}
	if len(data) > limit || json.Unmarshal(data, dst) != nil {
		return collector.PollFailure{Code: "sentinel_alert_response"}
	}
	return nil
}

func (c AlertConnector) workspaceID(ctx context.Context) (string, error) {
	target := c.Origin.ResolveReference(&url.URL{Path: c.Workspace, RawQuery: "api-version=2025-02-01"})
	var ws struct {
		ID         string
		Properties struct{ CustomerID string }
	}
	if err := getJSON(ctx, c.API, http.MethodGet, target.String(), nil, &ws); err != nil {
		return "", err
	}
	if !strings.EqualFold(ws.ID, c.Workspace) || !UUID.MatchString(ws.Properties.CustomerID) {
		return "", collector.PollFailure{Code: "sentinel_scope"}
	}
	return ws.Properties.CustomerID, nil
}

var alertColumns = []string{"SystemAlertId", "Title", "AlertSeverity", "Status", "TimeGenerated", "Ingested"}

func (c AlertConnector) pollAlerts(ctx context.Context, from, to time.Time) error {
	id, err := c.workspaceID(ctx)
	if err != nil {
		return err
	}
	target := c.LogsOrigin.ResolveReference(&url.URL{Path: "/v1/workspaces/" + id + "/query"})
	type interval struct{ from, to time.Time }
	pending := []interval{{from, to}}
	for queries := 0; len(pending) != 0; queries++ {
		if queries >= 500 {
			return collector.PollFailure{Code: "sentinel_alert_response"}
		}
		window := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		kql := fmt.Sprintf(`SecurityAlert
| extend Ingested = ingestion_time()
| where Ingested >= datetime(%s) and Ingested < datetime(%s)
| project SystemAlertId, Title=substring(coalesce(DisplayName, AlertName), 0, 512), AlertSeverity, Status, TimeGenerated, Ingested
| take %d`, window.from.Format(time.RFC3339Nano), window.to.Format(time.RFC3339Nano), alertPageLimit+1)
		body, _ := json.Marshal(map[string]string{"query": kql})
		var result struct {
			Error  json.RawMessage
			Tables []struct {
				Name    string
				Columns []struct{ Name string }
				Rows    [][]string
			}
		}
		if err := getJSON(ctx, c.LogsAPI, http.MethodPost, target.String(), body, &result); err != nil {
			return err
		}
		// Azure can report a partial query failure with HTTP 200.
		if len(result.Error) != 0 || len(result.Tables) != 1 || result.Tables[0].Name != "PrimaryResult" {
			return collector.PollFailure{Code: "sentinel_alert_response", Retry: len(result.Error) != 0}
		}
		table := result.Tables[0]
		if len(table.Columns) != len(alertColumns) || table.Rows == nil || len(table.Rows) > alertPageLimit+1 {
			return collector.PollFailure{Code: "sentinel_alert_response"}
		}
		for i, col := range table.Columns {
			if col.Name != alertColumns[i] {
				return collector.PollFailure{Code: "sentinel_alert_response"}
			}
		}
		if len(table.Rows) > alertPageLimit {
			mid := window.from.Add(window.to.Sub(window.from) / 2).Truncate(time.Millisecond)
			if !mid.After(window.from) || !mid.Before(window.to) {
				return collector.PollFailure{Code: "sentinel_alert_response"}
			}
			pending = append(pending, interval{mid, window.to}, interval{window.from, mid})
			continue
		}
		records := make([]collector.Record[AlertEvidence], 0, len(table.Rows))
		for _, row := range table.Rows {
			record, err := c.alertRecord(row, window.from, window.to)
			if err != nil {
				return err
			}
			records = append(records, record)
		}
		for i := 0; i < len(records); i += 20 {
			if err := collector.Send(ctx, c.Intake, c.IntakeURL.String(), c.Token, records[i:min(i+20, len(records))]); err != nil {
				var status collector.HTTPError
				if errors.Is(err, collector.ErrRejected) || (errors.As(err, &status) && status < 500 && status != 429 && status != 408) {
					return collector.PollFailure{Code: "intake_rejected"}
				}
				return collector.PollFailure{Code: "intake_unavailable", Retry: true}
			}
		}
	}
	return nil
}

func (c AlertConnector) alertRecord(row []string, from, to time.Time) (collector.Record[AlertEvidence], error) {
	var zero collector.Record[AlertEvidence]
	failure := collector.PollFailure{Code: "sentinel_alert_response"}
	if len(row) != len(alertColumns) {
		return zero, failure
	}
	generated, genErr := time.Parse(time.RFC3339Nano, row[4])
	ingested, ingErr := time.Parse(time.RFC3339Nano, row[5])
	if genErr != nil || ingErr != nil || ingested.Before(from) || !ingested.Before(to) {
		return zero, failure
	}
	title := strings.Join(strings.Fields(row[1]), " ")
	if !alertText(title, 512) {
		title = "Microsoft Sentinel alert"
	}
	severity := strings.ToLower(row[2])
	if !slices.Contains([]string{"critical", "high", "medium", "low", "informational"}, severity) {
		severity = "unknown"
	}
	status := strings.ToLower(row[3])
	if !alertText(status, 64) {
		status = "unknown"
	}
	e := AlertEvidence{Workspace: strings.ToLower(c.Workspace), ID: row[0], Title: title, Severity: severity, Status: status, Generated: generated.UTC()}
	if !e.Valid() {
		return zero, failure
	}
	data, _ := json.Marshal(e)
	return collector.Record[AlertEvidence]{ID: fmt.Sprintf("sentinel-alert-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Generated.UnixMilli(), "class_uid": FindingClass, "activity_id": 1, "status_id": 0,
		"message": e.Title, "sentinel_alert": e,
	}}, nil
}

func CollectAlerts(ctx context.Context, c AlertConnector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "sentinel-alerts", Scope: strings.ToLower(c.Workspace),
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.Token, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.pollAlerts)
}
