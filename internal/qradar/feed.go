package qradar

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

const offensePath = "/api/siem/offenses"
const apiVersion = "25.0"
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
	return host, id, ok && validHost(host) && err == nil && id >= 0 && strconv.FormatInt(id, 10) == raw
}

type Evidence struct {
	Account  string `json:"account"`
	ID       int64  `json:"offense_id"`
	Title    string `json:"title"`
	Severity int    `json:"severity"`
	Status   string `json:"status"`
	Created  int64  `json:"first_persisted_at_ms"`
	Updated  int64  `json:"last_persisted_at_ms"`
}

func (e Evidence) Valid() bool {
	_, _, ok := Scope(e.Account)
	return ok && e.ID > 0 && textValid(e.Title) && e.Severity >= 0 && e.Severity <= 10 &&
		(e.Status == "open" || e.Status == "hidden" || e.Status == "closed") &&
		e.Created > 0 && e.Updated >= e.Created && e.Updated <= maxTimestamp
}

func textValid(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 512 && !strings.ContainsFunc(s, unicode.IsControl)
}

func (e Evidence) AlertSeverity() string {
	switch {
	case e.Severity >= 9:
		return "critical"
	case e.Severity >= 7:
		return "high"
	case e.Severity >= 4:
		return "medium"
	default:
		return "low"
	}
}

func (e Evidence) Activity() int {
	if e.Created == e.Updated {
		return 1
	}
	return 2
}

type offense struct {
	ID          int64
	Description string
	Severity    *int
	Status      string
	DomainID    *int64 `json:"domain_id"`
	Created     int64  `json:"first_persisted_time"`
	Updated     int64  `json:"last_persisted_time"`
}

type Connector struct {
	API, Intake                    *http.Client
	Origin, IntakeURL              *url.URL
	Account, APIToken, IntakeToken string
}

func (c Connector) record(item offense, domain int64) (collector.Record[Evidence], error) {
	if item.DomainID == nil || *item.DomainID != domain {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "qradar_scope"}
	}
	title := strings.Join(strings.Fields(item.Description), " ")
	if !textValid(title) {
		title = "IBM QRadar offense"
	}
	if item.Severity == nil {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "qradar_response"}
	}
	e := Evidence{Account: c.Account, ID: item.ID, Title: title, Severity: *item.Severity,
		Status: strings.ToLower(item.Status), Created: item.Created, Updated: item.Updated}
	if !e.Valid() {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "qradar_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("qradar-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated, "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "qradar_offense": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "qradar_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "qradar_unavailable"
		if status == 429 {
			code = "qradar_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "qradar_response"}
	}
}

func (c Connector) fetch(ctx context.Context, expression string) ([]offense, error) {
	query := url.Values{"filter": {expression}, "sort": {"+id"},
		"fields": {"id,description,severity,status,domain_id,first_persisted_time,last_persisted_time"}}
	target := c.Origin.ResolveReference(&url.URL{Path: offensePath, RawQuery: query.Encode()})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_response"}
	}
	req.Header.Set("SEC", c.APIToken)
	req.Header.Set("Version", apiVersion)
	req.Header.Set("Range", fmt.Sprintf("items=0-%d", pageSize-1))
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent {
		return nil, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, collector.PollFailure{Code: "qradar_unavailable", Retry: true}
	}
	var items []offense
	if len(data) > limit || json.Unmarshal(data, &items) != nil || items == nil || len(items) > pageSize {
		return nil, collector.PollFailure{Code: "qradar_response"}
	}
	return items, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	_, domain, _ := Scope(c.Account)
	begin, end := from.UnixMilli(), to.UnixMilli()
	var previousID int64
	// Seek by ID so an offense changing outside the window cannot shift page offsets.
	for range 500 {
		expression := fmt.Sprintf("domain_id=%d and last_persisted_time>=%d and last_persisted_time<%d and id>%d", domain, begin, end, previousID)
		items, err := c.fetch(ctx, expression)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		records := make([]collector.Record[Evidence], 0, len(items))
		for _, item := range items {
			if item.ID <= previousID || item.Updated < begin || item.Updated >= end {
				return collector.PollFailure{Code: "qradar_response"}
			}
			record, err := c.record(item, domain)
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
	return collector.PollFailure{Code: "qradar_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	host, _, ok := Scope(c.Account)
	if !ok || c.Origin.Host != host {
		return collector.PollFailure{Code: "qradar_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "qradar", Scope: c.Account,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
