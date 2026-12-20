package oktalog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

var uuid = regexp.MustCompile(`(?i)^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidOrg(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

type Connector struct {
	API, Intake       *http.Client
	Origin, IntakeURL *url.URL
	APIToken, Token   string
}

type entry struct {
	UUID      string `json:"uuid"`
	Published string `json:"published"`
	EventType string `json:"eventType"`
	Actor     struct {
		AlternateID string `json:"alternateId"`
	} `json:"actor"`
	Outcome struct {
		Result string `json:"result"`
	} `json:"outcome"`
}

type evidence struct {
	Org       string `json:"org"`
	UUID      string `json:"uuid"`
	Published string `json:"published"`
	EventType string `json:"event_type"`
	Actor     string `json:"actor,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
}

func validText(s string) bool { return len(s) <= 256 && !strings.ContainsFunc(s, unicode.IsControl) }
func (c Connector) record(e entry) (collector.Record[evidence], error) {
	at, err := time.Parse(time.RFC3339Nano, e.Published)
	if err != nil || at.UnixMilli() <= 0 || !uuid.MatchString(e.UUID) || e.EventType == "" ||
		!validText(e.EventType) || !validText(e.Actor.AlternateID) || !validText(e.Outcome.Result) {
		return collector.Record[evidence]{}, collector.PollFailure{Code: "okta_response"}
	}
	class, activity, status := 990004, 0, 0
	if e.EventType == "user.session.start" && e.Outcome.Result == "FAILURE" {
		class, activity, status = 3002, 1, 2
	}
	raw := evidence{c.Origin.Hostname(), strings.ToLower(e.UUID), at.UTC().Format(time.RFC3339Nano), e.EventType, e.Actor.AlternateID, e.Outcome.Result}
	return collector.Record[evidence]{ID: "okta-" + raw.UUID, Raw: raw, Normalized: map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(),
		"class_uid": class, "activity_id": activity, "status_id": status, "actor": raw.Actor,
		"message": strings.TrimSpace("Okta " + raw.EventType + " " + raw.Outcome), "okta_org": raw.Org}}, nil
}

func nextLink(values []string, origin *url.URL) (*url.URL, error) {
	var next *url.URL
	for _, header := range values {
		// Consume the URI as one unit before examining commas between link values.
		for rest := strings.TrimSpace(header); rest != ""; {
			if rest[0] != '<' {
				return nil, collector.PollFailure{Code: "okta_response"}
			}
			raw, params, ok := strings.Cut(rest[1:], ">")
			if !ok {
				return nil, collector.PollFailure{Code: "okta_response"}
			}
			attrs, remainder, _ := strings.Cut(params, ",")
			rest = strings.TrimSpace(remainder)
			for _, attr := range strings.Split(attrs, ";") {
				key, value, ok := strings.Cut(strings.TrimSpace(attr), "=")
				if !ok || key != "rel" || !hasNextRelation(value) {
					continue
				}
				u, err := url.Parse(raw)
				if err != nil || next != nil || len(raw) > 8192 || u.Scheme != origin.Scheme || u.Host != origin.Host ||
					u.User != nil || u.Fragment != "" || u.EscapedPath() != "/api/v1/logs" || u.RawQuery == "" {
					return nil, collector.PollFailure{Code: "okta_response"}
				}
				next = u
			}
		}
	}
	return next, nil
}

func hasNextRelation(value string) bool {
	for _, rel := range strings.Fields(strings.Trim(strings.TrimSpace(value), "\"")) {
		if rel == "next" {
			return true
		}
	}
	return false
}

func apiFailure(status int, headers http.Header) collector.PollFailure {
	switch {
	case status == 401 || status == 403:
		return collector.PollFailure{Code: "okta_access"}
	case status == 429:
		var delay time.Duration
		if n, err := strconv.ParseUint(headers.Get("Retry-After"), 10, 32); err == nil {
			delay = time.Duration(n) * time.Second
		} else if date, err := http.ParseTime(headers.Get("Retry-After")); err == nil {
			delay = max(0, time.Until(date))
		}
		if stamp, err := strconv.ParseInt(headers.Get("X-Rate-Limit-Reset"), 10, 64); err == nil {
			delay = max(delay, time.Until(time.Unix(stamp, 0)))
		}
		return collector.PollFailure{Code: "okta_throttled", Retry: true, Delay: delay}
	case status >= 500 || status == 408:
		return collector.PollFailure{Code: "okta_unavailable", Retry: true}
	default:
		return collector.PollFailure{Code: "okta_response"}
	}
}

func (c Connector) poll(ctx context.Context, from, to time.Time) error {
	target := c.Origin.ResolveReference(&url.URL{Path: "/api/v1/logs"})
	target.RawQuery = url.Values{"since": {from.Format(time.RFC3339)}, "until": {to.Format(time.RFC3339)}, "limit": {"100"}, "sortOrder": {"ASCENDING"}}.Encode()
	seen := map[string]bool{}
	for range 200 {
		if seen[target.String()] {
			break
		}
		seen[target.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return collector.PollFailure{Code: "okta_response"}
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "SSWS "+c.APIToken)
		res, err := c.API.Do(req)
		if err != nil {
			return collector.PollFailure{Code: "okta_unavailable", Retry: true}
		}
		if res.StatusCode != 200 {
			res.Body.Close()
			return apiFailure(res.StatusCode, res.Header)
		}
		const limit = 8 << 20
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		res.Body.Close()
		if err != nil {
			return collector.PollFailure{Code: "okta_unavailable", Retry: true}
		}
		var entries []entry
		if len(data) > limit || json.Unmarshal(data, &entries) != nil || entries == nil || len(entries) > 100 {
			return collector.PollFailure{Code: "okta_response"}
		}
		next, err := nextLink(res.Header.Values("Link"), c.Origin)
		if err != nil {
			return err
		}
		records := make([]collector.Record[evidence], 0, len(entries))
		for _, event := range entries {
			record, err := c.record(event)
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
		if next == nil {
			return nil
		}
		target = next
	}
	return collector.PollFailure{Code: "okta_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: "okta", Scope: c.Origin.String(), Directory: dir, Intake: c.Intake,
		URL: c.IntakeURL, Token: c.Token, Lag: 5 * time.Minute, Overlap: time.Hour, MaxAge: 89 * 24 * time.Hour}, now, c.poll)
}
