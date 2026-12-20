package servicenowsir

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
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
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

const tablePath = "/api/now/v2/table/sn_si_incident"
const dateLayout = "2006-01-02 15:04:05"

var sysID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func Scope(account string) (string, string, bool) {
	host, domain, ok := strings.Cut(account, ":")
	return host, domain, ok && validHost(host) && (domain == "global" || sysID.MatchString(domain))
}

func APIClient(ctx context.Context, client *http.Client, origin *url.URL, id, secret string) *http.Client {
	cfg := clientcredentials.Config{ClientID: id, ClientSecret: secret, TokenURL: origin.String() + "/oauth_token.do", AuthStyle: oauth2.AuthStyleInParams}
	api := cfg.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	api.Timeout, api.CheckRedirect = client.Timeout, client.CheckRedirect
	return api
}

type Evidence struct {
	Account  string `json:"account"`
	ID       string `json:"incident_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Created  int64  `json:"created_at_ms"`
	Updated  int64  `json:"updated_at_ms"`
}

func (e Evidence) Valid() bool {
	_, _, ok := Scope(e.Account)
	return ok && sysID.MatchString(e.ID) && textValid(e.Title, 512) && textValid(e.Status, 64) &&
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
	ID       string `json:"sys_id"`
	Title    string `json:"short_description"`
	Priority string
	State    string
	Domain   string `json:"sys_domain"`
	Created  string `json:"sys_created_on"`
	Updated  string `json:"sys_updated_on"`
}

type Connector struct {
	API, Intake          *http.Client
	Origin, IntakeURL    *url.URL
	Account, IntakeToken string
}

func (c Connector) record(item incident, domain string) (collector.Record[Evidence], error) {
	var zero collector.Record[Evidence]
	if item.Domain != domain {
		return zero, collector.PollFailure{Code: "servicenow_sir_scope"}
	}
	created, createErr := time.Parse(dateLayout, item.Created)
	updated, updateErr := time.Parse(dateLayout, item.Updated)
	title := strings.Join(strings.Fields(item.Title), " ")
	if !textValid(title, 512) {
		title = "ServiceNow security incident"
	}
	level := "unknown"
	switch item.Priority {
	case "1":
		level = "critical"
	case "2":
		level = "high"
	case "3":
		level = "medium"
	case "4", "5":
		level = "low"
	}
	e := Evidence{Account: c.Account, ID: item.ID, Title: title, Severity: level, Status: item.State,
		Created: created.UnixMilli(), Updated: updated.UnixMilli()}
	if createErr != nil || updateErr != nil || !e.Valid() {
		return zero, collector.PollFailure{Code: "servicenow_sir_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("servicenow-sir-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated, "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "servicenow_sir_incident": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "servicenow_sir_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "servicenow_sir_unavailable"
		if status == 429 {
			code = "servicenow_sir_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "servicenow_sir_response"}
	}
}

type page struct {
	Result []incident
	Total  int `json:"-"`
}

func (c Connector) fetch(ctx context.Context, q url.Values) (page, error) {
	var result page
	target := c.Origin.ResolveReference(&url.URL{Path: tablePath, RawQuery: q.Encode()})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return result, collector.PollFailure{Code: "servicenow_sir_response"}
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		var tokenErr *oauth2.RetrieveError
		if errors.As(err, &tokenErr) && tokenErr.Response != nil {
			if tokenErr.Response.StatusCode == http.StatusBadRequest {
				return result, collector.PollFailure{Code: "servicenow_sir_access"}
			}
			return result, responseError(tokenErr.Response.StatusCode, tokenErr.Response.Header.Get("Retry-After"))
		}
		return result, collector.PollFailure{Code: "servicenow_sir_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return result, collector.PollFailure{Code: "servicenow_sir_unavailable", Retry: true}
	}
	total, err := strconv.Atoi(res.Header.Get("X-Total-Count"))
	if err != nil || total < 0 || len(data) > limit || json.Unmarshal(data, &result) != nil || result.Result == nil {
		return result, collector.PollFailure{Code: "servicenow_sir_response"}
	}
	result.Total = total
	return result, nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	_, domain, _ := Scope(c.Account)
	expression := "sys_domain=" + domain + "^sys_updated_on>=" + from.Format(dateLayout) + "^sys_updated_on<" + to.Format(dateLayout) + "^ORDERBYsys_id"
	q := url.Values{"sysparm_query": {expression}, "sysparm_fields": {"sys_id,short_description,priority,state,sys_domain,sys_created_on,sys_updated_on"},
		"sysparm_limit": {strconv.Itoa(pageSize)}, "sysparm_display_value": {"false"}, "sysparm_exclude_reference_link": {"true"}}
	var previousID string
	total := -1
	for index := range 500 {
		offset := index * pageSize
		q.Set("sysparm_offset", strconv.Itoa(offset))
		page, err := c.fetch(ctx, q)
		if err != nil {
			return err
		}
		if total < 0 {
			total = page.Total
		}
		if page.Total != total || len(page.Result) != min(pageSize, max(0, total-offset)) {
			return collector.PollFailure{Code: "servicenow_sir_response", Retry: true}
		}
		records := make([]collector.Record[Evidence], 0, len(page.Result))
		for _, item := range page.Result {
			record, err := c.record(item, domain)
			if err != nil {
				return err
			}
			if item.ID <= previousID || record.Raw.Updated < from.UnixMilli() || record.Raw.Updated >= to.UnixMilli() {
				return collector.PollFailure{Code: "servicenow_sir_response", Retry: true}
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
		if offset+len(page.Result) == total {
			return nil
		}
	}
	return collector.PollFailure{Code: "servicenow_sir_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	host, _, ok := Scope(c.Account)
	if !ok || c.Origin.Host != host {
		return collector.PollFailure{Code: "servicenow_sir_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "servicenow-sir", Scope: c.Account,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
