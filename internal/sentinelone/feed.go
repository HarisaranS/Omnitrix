package sentinelone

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

const threatsPath = "/web/api/v2.1/threats"
const findingClass = 2004
const pageSize = 100

var ID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var consoleHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Console(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || len(u.Host) > 253 || !consoleHost.MatchString(u.Host) {
		return nil, false
	}
	u.Path = ""
	return u, true
}

type Evidence struct {
	AccountID  string    `json:"account_id"`
	ID         string    `json:"threat_id"`
	Title      string    `json:"title"`
	Confidence string    `json:"confidence"`
	Status     string    `json:"status"`
	Updated    time.Time `json:"updated_at"`
	Created    time.Time `json:"created_at"`
}

func (e Evidence) Valid() bool {
	return ID.MatchString(e.AccountID) && ID.MatchString(e.ID) && textValid(e.Title, 512) &&
		textValid(e.Status, 64) && e.Confidence == confidence(e.Confidence) &&
		e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created)
}

func textValid(s string, max int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

func confidence(name string) string {
	switch strings.ToLower(name) {
	case "malicious", "suspicious":
		return strings.ToLower(name)
	default:
		return "unknown"
	}
}

func (e Evidence) AlertSeverity() string {
	if e.Confidence == "malicious" {
		return "high"
	}
	return "medium"
}

func (e Evidence) Activity() int {
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}

type threat struct {
	AgentDetectionInfo struct {
		AccountID string
	}
	ThreatInfo struct {
		ID         string    `json:"threatId"`
		Title      string    `json:"threatName"`
		Confidence string    `json:"confidenceLevel"`
		Status     string    `json:"incidentStatus"`
		Updated    time.Time `json:"updatedAt"`
		Created    time.Time `json:"createdAt"`
	}
}

type Connector struct {
	API, Intake                      *http.Client
	Origin, IntakeURL                *url.URL
	AccountID, APIToken, IntakeToken string
}

func (c Connector) record(item threat) (collector.Record[Evidence], error) {
	if item.AgentDetectionInfo.AccountID != c.AccountID {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "sentinelone_scope"}
	}
	info := item.ThreatInfo
	title := info.Title
	if !textValid(title, 512) {
		title = "SentinelOne threat"
	}
	status := strings.ToLower(info.Status)
	if !textValid(status, 64) {
		status = "unknown"
	}
	e := Evidence{AccountID: c.AccountID, ID: info.ID, Title: title, Confidence: confidence(info.Confidence), Status: status,
		Updated: info.Updated.UTC(), Created: info.Created.UTC()}
	if !e.Valid() {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "sentinelone_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("sentinelone-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "sentinelone_threat": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "sentinelone_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "sentinelone_unavailable"
		if status == 429 {
			code = "sentinelone_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "sentinelone_response"}
	}
}

type page[T any] struct {
	Data       []T
	Errors     []json.RawMessage
	Pagination *struct {
		NextCursor string
	}
}

func fetchPage[T any](ctx context.Context, c Connector, path string, q url.Values) (page[T], error) {
	var result page[T]
	target := c.Origin.ResolveReference(&url.URL{Path: path, RawQuery: q.Encode()})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return result, collector.PollFailure{Code: "sentinelone_response"}
	}
	req.Header.Set("Authorization", "ApiToken "+c.APIToken)
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return result, collector.PollFailure{Code: "sentinelone_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return result, collector.PollFailure{Code: "sentinelone_unavailable", Retry: true}
	}
	if len(data) > limit || json.Unmarshal(data, &result) != nil {
		return result, collector.PollFailure{Code: "sentinelone_response"}
	}
	if len(result.Errors) != 0 || result.Data == nil || len(result.Data) > pageSize ||
		result.Pagination == nil || len(result.Pagination.NextCursor) > 16384 {
		return result, collector.PollFailure{Code: "sentinelone_response"}
	}
	return result, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	q := url.Values{
		"accountIds": {c.AccountID}, "updatedAt__gte": {from.Format(time.RFC3339)}, "updatedAt__lte": {to.Format(time.RFC3339)},
		"limit": {strconv.Itoa(pageSize)},
	}
	return pollPages(ctx, c, threatsPath, q, c.record, func(e Evidence) bool {
		return !e.Updated.Before(from) && !e.Updated.After(to)
	})
}

func pollPages[T, E any](ctx context.Context, c Connector, path string, q url.Values, normalize func(T) (collector.Record[E], error), inWindow func(E) bool) error {
	seen := map[string]bool{}
	for range 500 {
		p, err := fetchPage[T](ctx, c, path, q)
		if err != nil {
			return err
		}
		next := p.Pagination.NextCursor
		if next != "" && seen[next] {
			break
		}
		records := make([]collector.Record[E], 0, len(p.Data))
		for _, item := range p.Data {
			record, err := normalize(item)
			if err != nil {
				return err
			}
			if inWindow(record.Raw) {
				records = append(records, record)
			}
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
		if next == "" {
			return nil
		}
		seen[next] = true
		q.Set("cursor", next)
	}
	return collector.PollFailure{Code: "sentinelone_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	if !ID.MatchString(c.AccountID) {
		return collector.PollFailure{Code: "sentinelone_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "sentinelone", Scope: c.Origin.String() + "\x00" + c.AccountID,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
