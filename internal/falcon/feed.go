package falcon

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
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const alertsPath = "/alerts/combined/alerts/v1"
const findingClass = 2004
const pageSize = 100

var CID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func Region(region string) (*url.URL, bool) {
	host := map[string]string{
		"us-1": "api.crowdstrike.com", "us-2": "api.us-2.crowdstrike.com", "us-3": "api.us-3.crowdstrike.com",
		"eu-1": "api.eu-1.crowdstrike.com", "us-gov-1": "api.laggar.gcw.crowdstrike.com",
		"us-gov-2": "api.us-gov-2.crowdstrike.mil",
	}[region]
	return &url.URL{Scheme: "https", Host: host}, host != ""
}

type Evidence struct {
	CID      string    `json:"cid"`
	ID       string    `json:"alert_id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Updated  time.Time `json:"updated_at"`
	Created  time.Time `json:"created_at"`
}

func (e Evidence) Valid() bool {
	return CID.MatchString(e.CID) && textValid(e.ID, 1024) && textValid(e.Title, 512) &&
		textValid(e.Status, 64) && e.Severity == severity(e.Severity) &&
		e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created)
}

func textValid(s string, max int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

func severity(name string) string {
	switch strings.ToLower(name) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(name)
	default:
		return "unknown"
	}
}

func (e Evidence) AlertSeverity() string {
	if e.Severity == "unknown" {
		return "medium"
	}
	return e.Severity
}

func (e Evidence) Activity() int {
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}

type alert struct {
	CID      string
	ID       string `json:"composite_id"`
	Title    string `json:"display_name"`
	Name     string `json:"name"`
	Severity string `json:"severity_name"`
	Status   string
	Updated  time.Time `json:"updated_timestamp"`
	Created  time.Time `json:"created_timestamp"`
}

type Connector struct {
	API, Intake       *http.Client
	Origin, IntakeURL *url.URL
	CID, Token        string
}

func APIClient(ctx context.Context, client *http.Client, origin *url.URL, id, secret string) *http.Client {
	cfg := clientcredentials.Config{ClientID: id, ClientSecret: secret, TokenURL: origin.String() + "/oauth2/token", AuthStyle: oauth2.AuthStyleInParams}
	api := cfg.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	api.Timeout, api.CheckRedirect = client.Timeout, client.CheckRedirect
	return api
}

func (c Connector) record(item alert) (collector.Record[Evidence], error) {
	if item.CID != c.CID {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "falcon_scope"}
	}
	title := item.Title
	if !textValid(title, 512) {
		title = item.Name
	}
	if !textValid(title, 512) {
		title = "CrowdStrike Falcon alert"
	}
	status := strings.ToLower(item.Status)
	if !textValid(status, 64) {
		status = "unknown"
	}
	e := Evidence{CID: item.CID, ID: item.ID, Title: title, Severity: severity(item.Severity), Status: status, Updated: item.Updated.UTC(), Created: item.Created.UTC()}
	if !e.Valid() {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "falcon_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("falcon-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "falcon_alert": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "falcon_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "falcon_unavailable"
		if status == 429 {
			code = "falcon_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "falcon_response"}
	}
}

type query struct {
	Filter string `json:"filter"`
	Sort   string `json:"sort"`
	Limit  int    `json:"limit"`
	After  string `json:"after,omitempty"`
}

type page struct {
	Resources []alert
	Errors    []struct{ Code int }
	Meta      struct {
		Pagination struct{ After string }
	}
}

func (c Connector) fetch(ctx context.Context, q query) (page, error) {
	var result page
	body, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Origin.String()+alertsPath, bytes.NewReader(body))
	if err != nil {
		return result, collector.PollFailure{Code: "falcon_response"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		var auth *oauth2.RetrieveError
		if errors.As(err, &auth) && auth.Response != nil {
			if auth.Response.StatusCode == 400 {
				return result, collector.PollFailure{Code: "falcon_access"}
			}
			return result, responseError(auth.Response.StatusCode, auth.Response.Header.Get("Retry-After"))
		}
		return result, collector.PollFailure{Code: "falcon_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return result, collector.PollFailure{Code: "falcon_unavailable", Retry: true}
	}
	if len(data) > limit || json.Unmarshal(data, &result) != nil {
		return result, collector.PollFailure{Code: "falcon_response"}
	}
	if len(result.Errors) != 0 {
		return result, responseError(result.Errors[0].Code, res.Header.Get("Retry-After"))
	}
	if result.Resources == nil || len(result.Resources) > pageSize || len(result.Meta.Pagination.After) > 16384 {
		return result, collector.PollFailure{Code: "falcon_response"}
	}
	return result, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	q := query{
		Filter: fmt.Sprintf("cid:'%s'+updated_timestamp:>='%s'+updated_timestamp:<='%s'", c.CID, from.Format(time.RFC3339), to.Format(time.RFC3339)),
		Sort:   "composite_id|asc", Limit: pageSize,
	}
	seen := map[string]bool{}
	for range 500 {
		p, err := c.fetch(ctx, q)
		if err != nil {
			return err
		}
		next := p.Meta.Pagination.After
		if next != "" && seen[next] {
			break
		}
		records := make([]collector.Record[Evidence], 0, len(p.Resources))
		for _, item := range p.Resources {
			record, err := c.record(item)
			if err != nil {
				return err
			}
			if !record.Raw.Updated.Before(from) && !record.Raw.Updated.After(to) {
				records = append(records, record)
			}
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
		if next == "" {
			return nil
		}
		seen[next] = true
		q.After = next
	}
	return collector.PollFailure{Code: "falcon_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	if !CID.MatchString(c.CID) {
		return collector.PollFailure{Code: "falcon_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "falcon", Scope: c.Origin.String() + "\x00" + c.CID,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.Token, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
