package cortexxsoar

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

const incidentPath = "/xsoar/public/v1/incidents/search"
const findingClass = 2004
const pageSize = 100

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

var incidentID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)

type Evidence struct {
	Host     string    `json:"api_host"`
	ID       string    `json:"incident_id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   int       `json:"status"`
	Created  time.Time `json:"created_at"`
	Updated  time.Time `json:"updated_at"`
}

func (e Evidence) Valid() bool {
	return ValidHost(e.Host) && incidentID.MatchString(e.ID) && textValid(e.Title, 512) && e.Status >= 0 && e.Status <= 3 &&
		slices.Contains([]string{"unknown", "informational", "low", "medium", "high", "critical"}, e.Severity) &&
		e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created) && e.Updated.UnixMilli() <= 253402300799999
}

func textValid(s string, max int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

func severity(value float64) string {
	switch value {
	case 0.5:
		return "informational"
	case 1:
		return "low"
	case 2:
		return "medium"
	case 3:
		return "high"
	case 4:
		return "critical"
	default:
		return "unknown"
	}
}

func (e Evidence) AlertSeverity() string {
	switch e.Severity {
	case "informational":
		return "low"
	case "unknown":
		return "medium"
	default:
		return e.Severity
	}
}

func (e Evidence) Activity() int {
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}

type incident struct {
	ID, Name, Account string
	Severity          float64
	Status            *int
	Created, Modified time.Time
}

type Connector struct {
	API, Intake                            *http.Client
	Origin, IntakeURL                      *url.URL
	APIKeyID, APIKey, IntakeToken, Account string
}

func (c Connector) record(item incident) (collector.Record[Evidence], error) {
	var zero collector.Record[Evidence]
	if item.Account != "" && item.Account != c.Account {
		return zero, collector.PollFailure{Code: "cortex_xsoar_scope"}
	}
	title := strings.Join(strings.Fields(item.Name), " ")
	if !textValid(title, 512) {
		title = "Cortex XSOAR incident"
	}
	if item.Status == nil {
		return zero, collector.PollFailure{Code: "cortex_xsoar_response"}
	}
	updated := item.Modified
	if updated.IsZero() {
		updated = item.Created
	}
	e := Evidence{Host: c.Origin.Hostname(), ID: item.ID, Title: title, Severity: severity(item.Severity),
		Status: *item.Status, Created: item.Created.UTC(), Updated: updated.UTC()}
	if !e.Valid() {
		return zero, collector.PollFailure{Code: "cortex_xsoar_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("cortex-xsoar-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "cortex_xsoar_incident": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "cortex_xsoar_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "cortex_xsoar_unavailable"
		if status == 429 {
			code = "cortex_xsoar_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "cortex_xsoar_response"}
	}
}

type sortOrder struct {
	Field string `json:"field"`
	Asc   bool   `json:"asc"`
}

type query struct {
	From string      `json:"fromDate"`
	To   string      `json:"toDate"`
	Page int         `json:"page"`
	Size int         `json:"size"`
	Sort []sortOrder `json:"sort"`
}

type page struct {
	Data  []incident
	Total *int
}

func (c Connector) fetch(ctx context.Context, q query) (page, error) {
	var result page
	body, _ := json.Marshal(struct {
		Filter query `json:"filter"`
	}{q})
	target := c.Origin.ResolveReference(&url.URL{Path: incidentPath})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xsoar_response"}
	}
	req.Header.Set("Authorization", c.APIKey)
	req.Header.Set("x-xdr-auth-id", c.APIKeyID)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xsoar_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return result, collector.PollFailure{Code: "cortex_xsoar_unavailable", Retry: true}
	}
	if len(data) > limit || json.Unmarshal(data, &result) != nil {
		return result, collector.PollFailure{Code: "cortex_xsoar_response"}
	}
	if result.Total == nil || *result.Total < 0 || len(result.Data) > pageSize ||
		(result.Data == nil && *result.Total != 0) {
		return result, collector.PollFailure{Code: "cortex_xsoar_response"}
	}
	return result, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	q := query{From: from.Format(time.RFC3339), To: to.Format(time.RFC3339), Size: pageSize,
		Sort: []sortOrder{{Field: "created", Asc: true}, {Field: "id", Asc: true}}}
	seen := map[string]bool{}
	total := -1
	for index := range 500 {
		q.Page = index
		p, err := c.fetch(ctx, q)
		if err != nil {
			return err
		}
		if total < 0 {
			total = *p.Total
		}
		offset := index * pageSize
		if *p.Total != total || len(p.Data) != min(pageSize, max(0, total-offset)) {
			return collector.PollFailure{Code: "cortex_xsoar_response", Retry: true}
		}
		records := make([]collector.Record[Evidence], 0, len(p.Data))
		for _, item := range p.Data {
			if seen[item.ID] || item.Created.Before(from) || item.Created.After(to) {
				return collector.PollFailure{Code: "cortex_xsoar_response", Retry: true}
			}
			seen[item.ID] = true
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
		if offset+len(p.Data) == total {
			return nil
		}
	}
	return collector.PollFailure{Code: "cortex_xsoar_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "cortex-xsoar", Scope: c.Origin.String(),
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
