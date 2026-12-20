package m365

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
)

var ID = regexp.MustCompile(`^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)

func Supported(feed string) bool {
	switch feed {
	case "Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General":
		return true
	}
	return false
}

type Connector struct {
	API, Intake                    *http.Client
	Origin, IntakeURL              *url.URL
	Tenant, Publisher, Feed, Token string
}

type failure = collector.PollFailure

func classify(status int, header string) failure {
	if status == 401 || status == 403 {
		return failure{Code: "m365_access"}
	}
	if status != 429 && status != 408 && status < 500 {
		return failure{Code: "m365_response"}
	}
	code := "m365_unavailable"
	if status == 429 {
		code = "m365_throttled"
	}
	var delay time.Duration
	if n, err := strconv.ParseUint(header, 10, 32); err == nil {
		delay = time.Duration(n) * time.Second
	} else if at, err := http.ParseTime(header); err == nil {
		delay = max(0, time.Until(at))
	}
	return failure{Code: code, Retry: true, Delay: delay}
}

func (c Connector) path() string { return "/api/v1.0/" + c.Tenant + "/activity/feed/" }

func (c Connector) query(ctx context.Context, target *url.URL, limit int64, dst any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return "", failure{Code: "m365_response"}
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		var oauth *oauth2.RetrieveError
		if errors.As(err, &oauth) && oauth.Response != nil {
			if oauth.Response.StatusCode == 400 {
				return "", failure{Code: "m365_access"}
			}
			return "", classify(oauth.Response.StatusCode, oauth.Response.Header.Get("Retry-After"))
		}
		return "", failure{Code: "m365_unavailable", Retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", classify(res.StatusCode, res.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return "", failure{Code: "m365_unavailable", Retry: true}
	}
	if int64(len(data)) > limit || json.Unmarshal(data, dst) != nil {
		return "", failure{Code: "m365_response"}
	}
	return res.Header.Get("NextPageUri"), nil
}

func (c Connector) validateLink(raw string, content bool) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || len(raw) > 16384 || target.Scheme != c.Origin.Scheme || target.Host != c.Origin.Host ||
		target.User != nil || target.Fragment != "" || target.RawPath != "" {
		return nil, failure{Code: "m365_response"}
	}
	if content {
		id, ok := strings.CutPrefix(target.Path, c.path()+"audit/")
		if !ok || id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\") {
			return nil, failure{Code: "m365_response"}
		}
	} else if target.Path != c.path()+"subscriptions/content" {
		return nil, failure{Code: "m365_response"}
	}
	return target, nil
}

type evidence struct {
	ID             string
	OrganizationID string
	CreationTime   string
	Operation      string
	Workload       string
	UserId         string
	ResultStatus   string
}

func bounded(s string) bool {
	return len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

func (c Connector) record(item evidence) (collector.Record[evidence], error) {
	if !strings.EqualFold(item.OrganizationID, c.Tenant) {
		return collector.Record[evidence]{}, failure{Code: "m365_tenant"}
	}
	at, err := time.Parse(time.RFC3339Nano, item.CreationTime)
	if err != nil {
		at, err = time.Parse("2006-01-02T15:04:05.999999999", item.CreationTime)
	}
	if err != nil || at.UnixMilli() <= 0 || !ID.MatchString(item.ID) || item.Operation == "" ||
		!bounded(item.Operation) || !bounded(item.Workload) || !bounded(item.UserId) || !bounded(item.ResultStatus) {
		return collector.Record[evidence]{}, failure{Code: "m365_response"}
	}
	item.OrganizationID = strings.ToLower(item.OrganizationID)
	item.ID = strings.ToLower(item.ID)
	item.CreationTime = at.UTC().Format(time.RFC3339Nano)
	class, activity, status := 990002, 0, 0
	if strings.EqualFold(item.Workload, "AzureActiveDirectory") && strings.EqualFold(item.Operation, "UserLoginFailed") {
		class, activity, status = 3002, 1, 2
	}
	return collector.Record[evidence]{ID: "m365-" + item.ID, Raw: item, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": at.UnixMilli(), "class_uid": class, "activity_id": activity, "status_id": status,
		"actor": item.UserId, "message": strings.TrimSpace(item.Workload + " " + item.Operation), "m365_tenant_id": item.OrganizationID,
	}}, nil
}

func (c Connector) poll(ctx context.Context, start, end time.Time) error {
	target := c.Origin.ResolveReference(&url.URL{Path: c.path() + "subscriptions/content"})
	target.RawQuery = url.Values{"contentType": {c.Feed}, "startTime": {start.Format("2006-01-02T15:04:05")}, "endTime": {end.Format("2006-01-02T15:04:05")}, "PublisherIdentifier": {c.Publisher}}.Encode()
	pages, blobs := map[string]bool{}, map[string]bool{}
	for range 100 {
		if pages[target.String()] {
			break
		}
		pages[target.String()] = true
		var content []struct {
			URI  string `json:"contentUri"`
			Type string `json:"contentType"`
		}
		next, err := c.query(ctx, target, 2<<20, &content)
		if err != nil {
			return err
		}
		if content == nil {
			return failure{Code: "m365_response"}
		}
		for _, item := range content {
			blob, err := c.validateLink(item.URI, true)
			if err != nil || item.Type != c.Feed {
				return failure{Code: "m365_response"}
			}
			q := blob.Query()
			q.Set("PublisherIdentifier", c.Publisher)
			blob.RawQuery = q.Encode()
			if blobs[blob.String()] {
				continue
			}
			if len(blobs) >= 2000 {
				return failure{Code: "m365_response"}
			}
			blobs[blob.String()] = true
			var items []evidence
			more, err := c.query(ctx, blob, 16<<20, &items)
			if err != nil {
				return err
			}
			if items == nil || more != "" {
				return failure{Code: "m365_response"}
			}
			records := make([]collector.Record[evidence], 0, len(items))
			for _, audit := range items {
				record, err := c.record(audit)
				if err != nil {
					return err
				}
				records = append(records, record)
			}
			for i := 0; i < len(records); i += 20 {
				if err := collector.Send(ctx, c.Intake, c.IntakeURL.String(), c.Token, records[i:min(i+20, len(records))]); err != nil {
					var status collector.HTTPError
					if errors.Is(err, collector.ErrRejected) || (errors.As(err, &status) && status < 500 && status != 429 && status != 408) {
						return failure{Code: "intake_rejected"}
					}
					return failure{Code: "intake_unavailable", Retry: true}
				}
			}
		}
		if next == "" {
			return nil
		}
		target, err = c.validateLink(next, false)
		if err != nil {
			return err
		}
		q := target.Query()
		if value := q.Get("contentType"); value != "" && value != c.Feed {
			return failure{Code: "m365_response"}
		}
		q.Set("PublisherIdentifier", c.Publisher)
		target.RawQuery = q.Encode()
	}
	return failure{Code: "m365_response"}
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{
		Namespace: "m365", Scope: c.Tenant + "\x00" + c.Feed, Directory: dir, Intake: c.Intake, URL: c.IntakeURL,
		Token: c.Token, Lag: 5 * time.Minute, Overlap: 15 * time.Minute, MaxAge: 6 * 24 * time.Hour,
	}, now, c.poll)
}
