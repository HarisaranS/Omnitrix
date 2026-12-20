package visionone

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

const alertsPath = "/v3.0/workbench/alerts"
const profilePath = "/v3.0/business/profile"
const findingClass = 2004

var businessID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var alertID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func Origin(region string) (*url.URL, bool) {
	var host string
	switch region {
	case "us":
		host = "api.xdr.trendmicro.com"
	case "jp":
		host = "api.xdr.trendmicro.co.jp"
	case "au", "ca", "eu", "id", "in", "mea", "sg", "uk", "za":
		host = "api." + region + ".xdr.trendmicro.com"
	default:
		return nil, false
	}
	return &url.URL{Scheme: "https", Host: host}, true
}

func ValidAccount(account string) bool {
	region, id, ok := strings.Cut(account, ":")
	_, regionOK := Origin(region)
	return ok && regionOK && businessID.MatchString(id)
}

type Evidence struct {
	Account  string    `json:"account"`
	ID       string    `json:"alert_id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created_at"`
	Updated  time.Time `json:"updated_at"`
}

func (e Evidence) Valid() bool {
	return ValidAccount(e.Account) && alertID.MatchString(e.ID) && textValid(e.Title, 512) && textValid(e.Status, 64) &&
		e.Severity == severity(e.Severity) && e.Created.UnixMilli() > 0 && !e.Updated.Before(e.Created)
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
	if e.Created.Equal(e.Updated) {
		return 1
	}
	return 2
}

type alert struct {
	ID       string
	Model    string
	Severity string
	Status   string
	Created  time.Time `json:"createdDateTime"`
	Updated  time.Time `json:"updatedDateTime"`
}

type Connector struct {
	API, Intake                  *http.Client
	Origin, IntakeURL            *url.URL
	Account, APIKey, IntakeToken string
}

func (c Connector) record(item alert) (collector.Record[Evidence], error) {
	title := item.Model
	if !textValid(title, 512) {
		title = "Trend Micro Vision One alert"
	}
	status := item.Status
	if !textValid(status, 64) {
		status = "unknown"
	}
	e := Evidence{Account: c.Account, ID: item.ID, Title: title, Severity: severity(item.Severity), Status: status,
		Created: item.Created.UTC(), Updated: item.Updated.UTC()}
	if !e.Valid() {
		return collector.Record[Evidence]{}, collector.PollFailure{Code: "vision_one_response"}
	}
	data, _ := json.Marshal(e)
	return collector.Record[Evidence]{ID: fmt.Sprintf("vision-one-%x", sha256.Sum256(data)), Raw: e, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": e.Updated.UnixMilli(), "class_uid": findingClass, "activity_id": e.Activity(), "status_id": 0,
		"message": e.Title, "vision_one_alert": e,
	}}, nil
}

func responseError(status int, retryAfter string) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "vision_one_access"}
	case status == 429 || status >= 500 || status == 408:
		var wait time.Duration
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			wait = time.Duration(n) * time.Second
		} else if at, err := http.ParseTime(retryAfter); err == nil {
			wait = max(0, time.Until(at))
		}
		code := "vision_one_unavailable"
		if status == 429 {
			code = "vision_one_throttled"
		}
		return collector.PollFailure{Code: code, Retry: true, Delay: wait}
	default:
		return collector.PollFailure{Code: "vision_one_response"}
	}
}

func (c Connector) get(ctx context.Context, target *url.URL, limit int64, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return collector.PollFailure{Code: "vision_one_response"}
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		return collector.PollFailure{Code: "vision_one_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return responseError(res.StatusCode, res.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return collector.PollFailure{Code: "vision_one_unavailable", Retry: true}
	}
	if int64(len(data)) > limit || json.Unmarshal(data, dst) != nil {
		return collector.PollFailure{Code: "vision_one_response"}
	}
	return nil
}

func (c Connector) verifyBusiness(ctx context.Context) error {
	// Regional hosts are shared across businesses. Verify the API key's business before reading alerts.
	var profile struct {
		BusinessID string
	}
	if err := c.get(ctx, c.Origin.ResolveReference(&url.URL{Path: profilePath}), 64<<10, &profile); err != nil {
		return err
	}
	_, expected, _ := strings.Cut(c.Account, ":")
	if !strings.EqualFold(profile.BusinessID, expected) {
		return collector.PollFailure{Code: "vision_one_scope"}
	}
	return nil
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	q := url.Values{"startDateTime": {from.Format(time.RFC3339)}, "endDateTime": {to.Format(time.RFC3339)},
		"dateTimeTarget": {"updatedDateTime"}, "orderBy": {"id asc"}}
	return pollPages(ctx, c, alertsPath, q, c.record, func(e Evidence) bool {
		return !e.Updated.Before(from) && e.Updated.Before(to)
	})
}

func pollPages[T, E any](ctx context.Context, c Connector, path string, q url.Values, normalize func(T) (collector.Record[E], error), inWindow func(E) bool) error {
	if err := c.verifyBusiness(ctx); err != nil {
		return err
	}
	target := c.Origin.ResolveReference(&url.URL{Path: path, RawQuery: q.Encode()})
	seen := map[string]bool{}
	for range 500 {
		if seen[target.String()] {
			break
		}
		seen[target.String()] = true
		var page struct {
			Items    []T
			NextLink string
			Count    *int
			Error    json.RawMessage
		}
		if err := c.get(ctx, target, 32<<20, &page); err != nil {
			return err
		}
		if len(page.Error) != 0 || page.Items == nil || len(page.Items) > 500 ||
			(page.Count != nil && *page.Count != len(page.Items)) {
			return collector.PollFailure{Code: "vision_one_response"}
		}
		var next *url.URL
		if page.NextLink != "" {
			ref, err := url.Parse(page.NextLink)
			if err != nil || len(page.NextLink) > 16384 {
				return collector.PollFailure{Code: "vision_one_scope"}
			}
			next = target.ResolveReference(ref)
			if next.Scheme != c.Origin.Scheme || next.Host != c.Origin.Host ||
				next.EscapedPath() != path || next.User != nil || next.Fragment != "" || next.Opaque != "" {
				return collector.PollFailure{Code: "vision_one_scope"}
			}
		}
		records := make([]collector.Record[E], 0, len(page.Items))
		for _, item := range page.Items {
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
		if next == nil {
			return nil
		}
		target = next
	}
	return collector.PollFailure{Code: "vision_one_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	if !ValidAccount(c.Account) {
		return collector.PollFailure{Code: "vision_one_scope"}
	}
	return collector.PollWindow(ctx, collector.Window{Namespace: "vision-one", Scope: c.Account,
		Directory: dir, Intake: c.Intake, URL: c.IntakeURL, Token: c.IntakeToken, Lag: 5 * time.Minute, Overlap: 15 * time.Minute,
		MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
