package cortexxdr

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
)

const issuePath = "/public_api/v1/issue/search"
const findingClass = 2004
const pageSize = 100
const maxTimestamp = 253402300799999

var KeyID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var apiHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidHost(host string) bool {
	return len(host) <= 253 && apiHost.MatchString(host)
}

func Origin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || !ValidHost(u.Host) {
		return nil, false
	}
	u.Path = ""
	return u, true
}

type Evidence struct {
	Host     string `json:"api_host"`
	ID       int64  `json:"issue_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Inserted int64  `json:"inserted_at_ms"`
	Updated  int64  `json:"updated_at_ms"`
}

func (e Evidence) Valid() bool {
	return ValidHost(e.Host) && e.ID > 0 && textValid(e.Title, 512) && textValid(e.Status, 64) &&
		e.Severity == severity(e.Severity) && e.Inserted > 0 && e.Updated >= e.Inserted && e.Updated <= maxTimestamp
}

func textValid(s string, max int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

func severity(name string) string {
	switch strings.ToLower(name) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(name)
	default:
		return "unknown"
	}
}

func (e Evidence) AlertSeverity() string {
	switch e.Severity {
	case "info":
		return "low"
	case "unknown":
		return "medium"
	default:
		return e.Severity
	}
}

func (e Evidence) Activity() int {
	if e.Inserted == e.Updated {
		return 1
	}
	return 2
}

type issue struct {
	ID       int64
	Name     string
	Severity string
	Status   string `json:"status.progress"`
	Inserted int64  `json:"_insert_time"`
	Updated  int64  `json:"last_update_timestamp"`
}

type Connector struct {
	API, Intake                   *http.Client
	Origin, IntakeURL             *url.URL
	APIKeyID, APIKey, IntakeToken string
}

func (c Connector) record(item issue) (collector.Record[Evidence], error) {
	title := item.Name
	if !textValid(title, 512) {
		title = "Cortex XDR issue"
	}
	status := item.Status
	if !textValid(status, 64) {
		status = "unknown"
	}
	updated := item.Updated
	if updated == 0 {
		updated = item.Inserted
	}
	e := Evidence{Host: c.Origin.Hostname(), ID: item.ID, Title: title, Severity: severity(item.Severity), Status: status,
		Inserted: item.Inserted, Updated: updated}
	if !e.Valid() {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "cortex_xdr_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("cortex-xdr-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated, "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "cortex_xdr_issue": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "cortex_xdr_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "cortex_xdr_unavailable"
		if status == 429 {
			code = "cortex_xdr_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "cortex_xdr_response"}
	}
}

type filter struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    int64  `json:"value"`
}

type sortOrder struct {
	Field   string `json:"field"`
	Keyword string `json:"keyword"`
}

type query struct {
	Filters []filter  `json:"filters"`
	From    int       `json:"search_from"`
	To      int       `json:"search_to"`
	Sort    sortOrder `json:"sort"`
}

type page struct {
	Reply *struct {
		Data        []issue
		FilterCount *int `json:"FILTER_COUNT"`
	}
	Error json.RawMessage
}

func (c Connector) fetch(ctx context.Context, q query) (page, error) {
	var result page
	body, _ := json.Marshal(struct {
		Query query `json:"request_data"`
	}{q})
	target := c.Origin.ResolveReference(&url.URL{Path: issuePath})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xdr_response"}
	}
	req.Header.Set("Authorization", c.APIKey)
	req.Header.Set("x-xdr-auth-id", c.APIKeyID)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xdr_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xdr_unavailable", Retry: true}
	}
	if len(data) > limit || json.Unmarshal(data, &result) != nil {
		return result, collector.PollFailure{Code: "cortex_xdr_response"}
	}
	if len(result.Error) != 0 || result.Reply == nil || result.Reply.Data == nil || len(result.Reply.Data) > pageSize ||
		result.Reply.FilterCount == nil || *result.Reply.FilterCount < len(result.Reply.Data) {
		return result, collector.PollFailure{Code: "cortex_xdr_response"}
	}
	return result, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	q := query{
		Filters: []filter{{"_insert_time", "gte", from.UnixMilli()}, {"_insert_time", "lte", to.UnixMilli()}},
		Sort:    sortOrder{Field: "id", Keyword: "asc"},
	}
	var previousID int64
	for index := range 500 {
		q.From, q.To = index*pageSize, (index+1)*pageSize
		p, err := c.fetch(ctx, q)
		if err != nil {
			return err
		}
		last := len(p.Reply.Data) < pageSize
		if last && *p.Reply.FilterCount > q.From+len(p.Reply.Data) {
			return collector.PollFailure{Code: "cortex_xdr_response"}
		}
		records := make([]collector.Record[Evidence], 0, len(p.Reply.Data))
		for _, item := range p.Reply.Data {
			if item.ID <= previousID || item.Inserted < from.UnixMilli() || item.Inserted > to.UnixMilli() {
				return collector.PollFailure{Code: "cortex_xdr_response"}
			}
			previousID = item.ID
			record, err := c.record(item)
			if err != nil {
				return err
			}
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
		if last {
			return nil
		}
	}
	return collector.PollFailure{Code: "cortex_xdr_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "cortex-xdr", Scope: c.Origin.String(),
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
