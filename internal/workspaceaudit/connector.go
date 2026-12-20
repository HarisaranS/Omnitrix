package workspaceaudit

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
)

var CustomerID = regexp.MustCompile(`^C[A-Za-z0-9]{1,63}$`)

func Supported(app string) bool { return app == "login" || app == "admin" || app == "drive" }

type Connector struct {
	API, Intake          *http.Client
	Origin, IntakeURL    *url.URL
	Customer, App, Token string
}
type activity struct {
	ID struct {
		Time      string `json:"time"`
		Qualifier string `json:"uniqueQualifier"`
		App       string `json:"applicationName"`
		Customer  string `json:"customerId"`
	} `json:"id"`
	Actor struct {
		Email string `json:"email"`
	} `json:"actor"`
	Events []struct {
		Name string `json:"name"`
	} `json:"events"`
}
type evidence struct {
	Customer  string   `json:"customer_id"`
	App       string   `json:"application"`
	Time      string   `json:"time"`
	Qualifier string   `json:"unique_qualifier"`
	Actor     string   `json:"actor,omitempty"`
	Events    []string `json:"events"`
}

func validLabel(text string) bool {
	return len(text) <= 256 && !strings.ContainsFunc(text, unicode.IsControl)
}
func (c Connector) record(a activity) (collector.Record[evidence], error) {
	var zero collector.Record[evidence]
	if a.ID.Customer != c.Customer || a.ID.App != c.App {
		return zero, collector.PollFailure{Code: "gws_scope"}
	}
	at, err := time.Parse(time.RFC3339Nano, a.ID.Time)
	qualifier, qerr := strconv.ParseInt(a.ID.Qualifier, 10, 64)
	if err != nil || qerr != nil || at.UnixMilli() <= 0 || !validLabel(a.Actor.Email) || len(a.Events) == 0 || len(a.Events) > 64 {
		return zero, collector.PollFailure{Code: "gws_response"}
	}
	names := make([]string, 0, len(a.Events))
	for _, event := range a.Events {
		if event.Name == "" || !validLabel(event.Name) {
			return zero, collector.PollFailure{Code: "gws_response"}
		}
		names = append(names, event.Name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	class, action, status := 990003, 0, 0
	if c.App == "login" && slices.Contains(names, "login_failure") {
		class, action, status = 3002, 1, 2
	}
	raw := evidence{c.Customer, c.App, at.UTC().Format(time.RFC3339Nano), strconv.FormatInt(qualifier, 10), a.Actor.Email, names}
	id := fmt.Sprintf("gws-%x", sha256.Sum256([]byte(strings.Join([]string{raw.Customer, raw.App, raw.Time, raw.Qualifier}, "\x00"))))
	return collector.Record[evidence]{ID: id, Raw: raw, Normalized: map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(), "class_uid": class,
		"activity_id": action, "status_id": status, "actor": raw.Actor, "message": "Google Workspace " + c.App + " " + names[0], "workspace_customer_id": c.Customer}}, nil
}

func apiFailure(status int, retryAfter string) collector.PollFailure {
	f := collector.PollFailure{Code: "gws_response"}
	switch {
	case status == 401 || status == 403 || status == 400:
		f.Code = "gws_access"
	case status == 429:
		f.Code, f.Retry = "gws_throttled", true
	case status >= 500 || status == 408:
		f.Code, f.Retry = "gws_unavailable", true
	}
	if f.Retry {
		if n, err := strconv.ParseUint(retryAfter, 10, 32); err == nil {
			f.Delay = time.Duration(n) * time.Second
		} else if date, err := http.ParseTime(retryAfter); err == nil {
			f.Delay = max(0, time.Until(date))
		}
	}
	return f
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	target := c.Origin.ResolveReference(&url.URL{Path: "/admin/reports/v1/activity/users/all/applications/" + c.App})
	q := url.Values{"customerId": {c.Customer}, "startTime": {from.Format(time.RFC3339)}, "endTime": {to.Format(time.RFC3339)},
		"maxResults": {"100"}, "fields": {"kind,nextPageToken,items(id,actor(email),events(name))"}}
	seen := map[string]bool{}
	for range 200 {
		target.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return collector.PollFailure{Code: "gws_response"}
		}
		res, err := c.API.Do(req)
		if err != nil {
			var auth *oauth2.RetrieveError
			if errors.As(err, &auth) && auth.Response != nil {
				return apiFailure(auth.Response.StatusCode, auth.Response.Header.Get("Retry-After"))
			}
			return collector.PollFailure{Code: "gws_unavailable", Retry: true}
		}
		if res.StatusCode != http.StatusOK {
			// Google may return a 403 for request-quota exhaustion as well as access denial.
			if res.StatusCode == 403 {
				var body struct {
					Error struct{ Errors []struct{ Reason string } }
				}
				_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body)
				for _, item := range body.Error.Errors {
					if item.Reason == "rateLimitExceeded" || item.Reason == "userRateLimitExceeded" {
						res.StatusCode = 429
						break
					}
				}
			}
			res.Body.Close()
			return apiFailure(res.StatusCode, res.Header.Get("Retry-After"))
		}
		var page struct {
			Kind          string
			Items         []activity
			NextPageToken string
		}
		const limit = 2 << 20
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		res.Body.Close()
		if err != nil {
			return collector.PollFailure{Code: "gws_unavailable", Retry: true}
		}
		if len(data) > limit || json.Unmarshal(data, &page) != nil || (page.Kind != "reports#activities" && page.Kind != "reports#auditActivities" && page.Kind != "admin#reports#activities") || len(page.Items) > 100 || len(page.NextPageToken) > 4096 {
			return collector.PollFailure{Code: "gws_response"}
		}
		records := make([]collector.Record[evidence], 0, len(page.Items))
		for _, item := range page.Items {
			record, err := c.record(item)
			if err != nil {
				return err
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
		if page.NextPageToken == "" {
			return nil
		}
		if seen[page.NextPageToken] {
			break
		}
		seen[page.NextPageToken] = true
		q.Set("pageToken", page.NextPageToken)
	}
	return collector.PollFailure{Code: "gws_response"}
}
func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "gws", Scope: c.Customer + "\x00" + c.App, Directory: dir,
		Intake: c.Intake, URL: c.IntakeURL, Token: c.Token, Lag: 15 * time.Minute, Overlap: 2 * time.Hour, MaxAge: 30 * 24 * time.Hour}, now, c.poll)
}
