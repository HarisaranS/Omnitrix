package qradarsoar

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
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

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
	Account  string `json:"account"`
	ID       int64  `json:"incident_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Created  int64  `json:"created_at_ms"`
	Updated  int64  `json:"updated_at_ms"`
}

func (e Evidence) Valid() bool {
	_, _, ok := Scope(e.Account)
	return ok && e.ID > 0 && textValid(e.Title, 512) && textValid(e.Status, 64) &&
		slices.Contains([]string{"unknown", "low", "medium", "high", "critical"}, e.Severity) &&
		e.Created > 0 && e.Updated >= e.Created && e.Updated <= maxTimestamp
}

func textValid(s string, limit int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
}

func (e Evidence) AlertSeverity() string {
	if e.Severity == "unknown" {
		return "medium"
	}
	return e.Severity
}

func (e Evidence) Activity() int {
	if e.Created == e.Updated {
		return 1
	}
	return 2
}

type incident struct {
	ID       int64
	OrgID    *int64 `json:"org_id"`
	Name     string
	Severity json.RawMessage `json:"severity_code"`
	Status   string          `json:"plan_status"`
	Created  int64           `json:"create_date"`
	Updated  int64           `json:"inc_last_modified_date"`
}

type Connector struct {
	API, Intake                         *http.Client
	Origin, IntakeURL                   *url.URL
	Account, KeyID, Secret, IntakeToken string
}

func (c Connector) record(item incident, org int64) (collector.Record[Evidence], error) {
	var zero collector.Record[Evidence]
	// The URL is organization-scoped. Some API representations also include the organization on each row.
	if item.OrgID != nil && *item.OrgID != org {
		return zero, collector.PollFailure{Code: "qradar_soar_scope"}
	}
	title := strings.Join(strings.Fields(item.Name), " ")
	if !textValid(title, 512) {
		title = "IBM QRadar SOAR incident"
	}
	var level string
	if json.Unmarshal(item.Severity, &level) != nil {
		var handle struct{ Name string }
		_ = json.Unmarshal(item.Severity, &handle)
		level = handle.Name
	}
	level = strings.ToLower(level)
	if !slices.Contains([]string{"low", "medium", "high", "critical"}, level) {
		level = "unknown"
	}
	status := strings.ToLower(item.Status)
	if !textValid(status, 64) {
		status = "unknown"
	}
	e := Evidence{Account: c.Account, ID: item.ID, Title: title, Severity: level, Status: status,
		Created: item.Created, Updated: item.Updated}
	if !e.Valid() {
		return zero, collector.PollFailure{Code: "qradar_soar_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("qradar-soar-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated, "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "qradar_soar_incident": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "qradar_soar_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "qradar_soar_unavailable"
		if status == 429 {
			code = "qradar_soar_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "qradar_soar_response"}
	}
}

type condition struct {
	Field  string `json:"field_name"`
	Method string `json:"method"`
	Value  int64  `json:"value"`
}

type filter struct {
	Conditions []condition `json:"conditions"`
}
type sortField struct {
	Field string `json:"field_name"`
	Type  string `json:"type"`
}

type query struct {
	Filters []filter    `json:"filters"`
	Sorts   []sortField `json:"sorts"`
	Start   int         `json:"start"`
	Length  int         `json:"length"`
}

func (c Connector) fetch(ctx context.Context, org int64, q query) ([]incident, error) {
	path := fmt.Sprintf("/rest/orgs/%d/incidents/query_paged", org)
	target := c.Origin.ResolveReference(&url.URL{Path: path, RawQuery: "handle_format=names&return_level=normal"})
	body, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_soar_response"}
	}
	req.SetBasicAuth(c.KeyID, c.Secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_soar_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_soar_unavailable", Retry: true}
	}
	var page struct {
		Data            []incident
		RecordsFiltered *int `json:"recordsFiltered"`
	}
	if len(data) > limit || json.Unmarshal(data, &page) != nil || page.Data == nil || len(page.Data) > pageSize ||
		(page.RecordsFiltered != nil && *page.RecordsFiltered < len(page.Data)) {
		return nil, collector.PollFailure{Code: "qradar_soar_response"}
	}
	return page.Data, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	_, org, _ := Scope(c.Account)
	begin, end := from.UnixMilli(), to.UnixMilli()
	var previousID int64
	q := query{Filters: []filter{{Conditions: []condition{
		{"inc_last_modified_date", "gte", begin}, {"inc_last_modified_date", "lte", end - 1}, {"id", "gt", 0},
	}}}, Sorts: []sortField{{Field: "id", Type: "asc"}}, Length: pageSize}
	// Search after the last ID to avoid gaps when records leave the modification window mid-poll.
	for range 500 {
		q.Filters[0].Conditions[2].Value = previousID
		items, err := c.fetch(ctx, org, q)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		records := make([]collector.Record[Evidence], 0, len(items))
		for _, item := range items {
			if item.ID <= previousID || item.Updated < begin || item.Updated >= end {
				return collector.PollFailure{Code: "qradar_soar_response"}
			}
			record, err := c.record(item, org)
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
	return collector.PollFailure{Code: "qradar_soar_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	host, _, ok := Scope(c.Account)
	if !ok || c.Origin.Host != host {
		return collector.PollFailure{Code: "qradar_soar_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "qradar-soar", Scope: c.Account,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
