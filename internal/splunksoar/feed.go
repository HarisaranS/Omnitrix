package splunksoar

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
)

const containerPath = "/rest/container"
const findingClass = 2004
const pageSize = 100
const maxTimestamp = 253402300799999

var apiHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validHost(host string) bool {
	return len(host) <= 253 && apiHost.MatchString(host)
}

func Origin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || !validHost(u.Host) {
		return nil, false
	}
	u.Path = ""
	return u, true
}

func Scope(account string) (string, int64, bool) {
	host, raw, ok := strings.Cut(account, ":")
	id, err := strconv.ParseInt(raw, 10, 64)
	return host, id, ok && validHost(host) && err == nil && id > 0 && strconv.FormatInt(id, 10) == raw
}

type Evidence struct {
	Account  string    `json:"account"`
	ID       int64     `json:"container_id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created_at"`
	Updated  time.Time `json:"updated_at"`
}

func (e Evidence) Valid() bool {
	_, _, ok := Scope(e.Account)
	return ok && e.ID > 0 && textValid(e.Title, 512) && textValid(e.Status, 64) && e.Severity == severity(e.Severity) &&
		e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created) && e.Updated.UnixMilli() <= maxTimestamp
}

func textValid(s string, limit int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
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

type apiTime struct{ time.Time }

func (t *apiTime) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		parsed, err = time.Parse("2006-01-02T15:04:05", value)
	}
	t.Time = parsed.UTC()
	return err
}

type container struct {
	ID                     int64
	Name, Severity, Status string
	Type                   string          `json:"container_type"`
	TenantID               json.RawMessage `json:"tenant_id"`
	Tenant                 json.RawMessage
	Created                apiTime `json:"create_time"`
	Updated                apiTime `json:"update_time"`
	Opened                 apiTime `json:"open_time"`
	Closed                 apiTime `json:"close_time"`
}

type Connector struct {
	API, Intake                    *http.Client
	Origin, IntakeURL              *url.URL
	Account, APIToken, IntakeToken string
}

func (c Connector) record(item container, tenant int64) (collector.Record[Evidence], error) {
	var zero collector.Record[Evidence]
	expected := strconv.FormatInt(tenant, 10)
	var verified bool
	for _, value := range []json.RawMessage{item.TenantID, item.Tenant} {
		switch string(value) {
		case "", "null":
		case expected, strconv.Quote(expected):
			verified = true
		default:
			return zero, collector.PollFailure{Code: "splunk_soar_scope"}
		}
	}
	if !verified || item.Type != "case" {
		return zero, collector.PollFailure{Code: "splunk_soar_scope"}
	}
	title := strings.Join(strings.Fields(item.Name), " ")
	if !textValid(title, 512) {
		title = "Splunk SOAR incident container"
	}
	status := strings.ToLower(item.Status)
	if !textValid(status, 64) {
		status = "unknown"
	}
	updated := item.Created.Time
	for _, timestamp := range []apiTime{item.Updated, item.Opened, item.Closed} {
		if timestamp.After(updated) {
			updated = timestamp.Time
		}
	}
	e := Evidence{Account: c.Account, ID: item.ID, Title: title, Severity: severity(item.Severity), Status: status,
		Created: item.Created.Time, Updated: updated}
	if !e.Valid() {
		return zero, collector.PollFailure{Code: "splunk_soar_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("splunk-soar-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "splunk_soar_container": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "splunk_soar_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "splunk_soar_unavailable"
		if status == 429 {
			code = "splunk_soar_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "splunk_soar_response"}
	}
}

func (c Connector) fetch(ctx context.Context, query url.Values) ([]container, error) {
	target := c.Origin.ResolveReference(&url.URL{Path: containerPath, RawQuery: query.Encode()})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, collector.PollFailure{Code: "splunk_soar_response"}
	}
	req.Header.Set("ph-auth-token", c.APIToken)
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return nil, collector.PollFailure{Code: "splunk_soar_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, collector.PollFailure{Code: "splunk_soar_unavailable", Retry: true}
	}
	var page struct {
		Data  []container
		Count *int
	}
	if len(data) > limit || json.Unmarshal(data, &page) != nil || page.Count == nil ||
		page.Data == nil || len(page.Data) != min(pageSize, *page.Count) {
		return nil, collector.PollFailure{Code: "splunk_soar_response", Retry: true}
	}
	return page.Data, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	_, tenant, _ := Scope(c.Account)
	query := url.Values{"_filter_tenant_id": {strconv.FormatInt(tenant, 10)}, "_filter_container_type": {strconv.Quote("case")},
		"_filter_create_time__gte": {strconv.Quote(from.Format(time.RFC3339Nano))},
		"_filter_create_time__lt":  {strconv.Quote(to.Format(time.RFC3339Nano))},
		"sort":                     {"id"}, "order": {"asc"}, "page_size": {strconv.Itoa(pageSize)}, "page": {"0"}}
	var previousID int64
	for range 500 {
		query.Set("_filter_id__gt", strconv.FormatInt(previousID, 10))
		items, err := c.fetch(ctx, query)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		records := make([]collector.Record[Evidence], 0, len(items))
		for _, item := range items {
			if item.ID <= previousID || item.Created.Before(from) || !item.Created.Before(to) {
				return collector.PollFailure{Code: "splunk_soar_response"}
			}
			record, err := c.record(item, tenant)
			if err != nil {
				return err
			}
			previousID = item.ID
			records = append(records, record)
		}
		for i := 0; i < len(records); i += 20 {
			if err := collector.Send(ctx, c.Intake, c.IntakeURL.String(), c.IntakeToken, records[i:min(i+20, len(records))]); err != nil {
				var status collector.HTTPError
				if errors.Is(err, collector.ErrRejected) || (errors.As(err, &status) && status < 500 && status != 429 && status != 408) {
					return collector.PollFailure{Code: "intake_rejected"}
				}
				return collector.PollFailure{Code: "intake_unavailable", Retry: true}
			}
		}
	}
	return collector.PollFailure{Code: "splunk_soar_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	host, _, ok := Scope(c.Account)
	if !ok || c.Origin.Host != host {
		return collector.PollFailure{Code: "splunk_soar_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "splunk-soar", Scope: c.Account,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
