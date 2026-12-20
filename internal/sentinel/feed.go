package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
)

const suffix = "/providers/Microsoft.SecurityInsights/incidents"
const version = "2025-09-01"
const FindingClass = 2004

var UUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var workspace = regexp.MustCompile(`(?i)^/subscriptions/[a-f0-9-]{36}/resourcegroups/[a-z0-9_().-]{1,90}/providers/microsoft\.operationalinsights/workspaces/[a-z0-9][a-z0-9-]{1,88}[a-z0-9]$`)

func ValidWorkspace(s string) bool {
	if !workspace.MatchString(s) {
		return false
	}
	parts := strings.Split(s, "/")
	return UUID.MatchString(parts[2]) && !strings.HasSuffix(parts[4], ".")
}

type Evidence struct {
	Workspace string    `json:"workspace"`
	ID        string    `json:"incident_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Updated   time.Time `json:"updated_at"`
	Created   time.Time `json:"created_at"`
}

func (e Evidence) Valid() bool {
	return ValidWorkspace(e.Workspace) && e.Workspace == strings.ToLower(e.Workspace) && UUID.MatchString(e.ID) &&
		e.Title != "" && len(e.Title) <= 512 && !strings.ContainsFunc(e.Title, unicode.IsControl) &&
		(e.Severity == "high" || e.Severity == "medium" || e.Severity == "low" || e.Severity == "informational") &&
		(e.Status == "new" || e.Status == "active" || e.Status == "closed") && e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created)
}
func (e Evidence) Activity() int {
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}
func (e Evidence) AlertSeverity() string {
	if e.Severity == "informational" {
		return "low"
	}
	return e.Severity
}

type incident struct {
	ID         string
	Name       string
	Properties struct {
		Title    string
		Severity string
		Status   string
		Created  time.Time `json:"createdTimeUtc"`
		Updated  time.Time `json:"lastModifiedTimeUtc"`
	}
}
type Connector struct {
	API, Intake       *http.Client
	Origin, IntakeURL *url.URL
	Workspace, Token  string
}

func (c Connector) record(item incident) (collector.Record[Evidence], error) {
	var zero collector.Record[Evidence]
	if !UUID.MatchString(item.Name) || !strings.EqualFold(item.ID, c.Workspace+suffix+"/"+item.Name) {
		return zero, collector.PollFailure{Code: "sentinel_scope"}
	}
	p := item.Properties
	e := Evidence{strings.ToLower(c.Workspace), strings.ToLower(item.Name), p.Title, strings.ToLower(p.Severity), strings.ToLower(p.Status), p.Updated.UTC(), p.Created.UTC()}
	if !e.Valid() {
		return zero, collector.PollFailure{Code: "sentinel_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("sentinel-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": FindingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "sentinel_incident": e,
	}}, nil
}
func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "sentinel_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "sentinel_unavailable"
		if status == 429 {
			code = "sentinel_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "sentinel_response"}
	}
}
func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	path := c.Workspace + suffix
	target := c.Origin.ResolveReference(&url.URL{Path: path})
	target.RawQuery = url.Values{"api-version": {version}, "$top": {"100"}, "$orderby": {"properties/lastModifiedTimeUtc asc"},
		"$filter": {"properties/lastModifiedTimeUtc ge " + from.Format(time.RFC3339) + " and properties/lastModifiedTimeUtc le " + to.Format(time.RFC3339)}}.Encode()
	seen := map[string]bool{}
	for range 200 {
		if seen[target.String()] {
			break
		}
		seen[target.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return collector.PollFailure{Code: "sentinel_response"}
		}
		req.Header.Set("Accept", "application/json")
		res, err := c.API.Do(req)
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
		if res.StatusCode != 200 {
			res.Body.Close()
			return responseError(res.StatusCode, res.Header.Get("Retry-After"))
		}
		const limit = 8 << 20
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		res.Body.Close()
		if err != nil {
			return collector.PollFailure{Code: "sentinel_unavailable", Retry: true}
		}
		var page struct {
			Value    []incident
			NextLink string
		}
		if len(data) > limit || json.Unmarshal(data, &page) != nil || page.Value == nil || len(page.Value) > 100 {
			return collector.PollFailure{Code: "sentinel_response"}
		}
		var next *url.URL
		if page.NextLink != "" {
			next, err = url.Parse(page.NextLink)
			if err != nil || len(page.NextLink) > 16384 || next.Scheme != c.Origin.Scheme || next.Host != c.Origin.Host ||
				next.User != nil || next.Fragment != "" || !strings.EqualFold(next.EscapedPath(), path) || next.Query().Get("api-version") != version {
				return collector.PollFailure{Code: "sentinel_scope"}
			}
		}
		records := make([]collector.Record[Evidence], 0, len(page.Value))
		for _, item := range page.Value {
			record, err := c.record(item)
			if err != nil {
				return err
			}
			if record.Raw.Updated.Before(from) || record.Raw.Updated.After(to) {
				continue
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
		if next == nil {
			return nil
		}
		target = next
	}
	return collector.PollFailure{Code: "sentinel_response"}
}
func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "sentinel", Scope: c.Origin.String() + "\x00" + strings.ToLower(c.Workspace),
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.Token, Lag: 5 * time.Minute, Overlap: 15 * time.Minute, MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
