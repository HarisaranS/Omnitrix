package m365

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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

type failure struct {
	code  string
	retry bool
	delay time.Duration
}

func (f failure) Error() string { return f.code }

func classify(status int, header string) failure {
	if status == 401 || status == 403 {
		return failure{code: "m365_access"}
	}
	if status != 429 && status != 408 && status < 500 {
		return failure{code: "m365_response"}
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
	return failure{code, true, delay}
}

func (c Connector) path() string { return "/api/v1.0/" + c.Tenant + "/activity/feed/" }

func (c Connector) query(ctx context.Context, target *url.URL, limit int64, dst any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return "", failure{code: "m365_response"}
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.API.Do(req)
	if err != nil {
		var oauth *oauth2.RetrieveError
		if errors.As(err, &oauth) && oauth.Response != nil {
			if oauth.Response.StatusCode == 400 {
				return "", failure{code: "m365_access"}
			}
			return "", classify(oauth.Response.StatusCode, oauth.Response.Header.Get("Retry-After"))
		}
		return "", failure{code: "m365_unavailable", retry: true}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", classify(res.StatusCode, res.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return "", failure{code: "m365_unavailable", retry: true}
	}
	if int64(len(data)) > limit || json.Unmarshal(data, dst) != nil {
		return "", failure{code: "m365_response"}
	}
	return res.Header.Get("NextPageUri"), nil
}

func (c Connector) validateLink(raw string, content bool) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || len(raw) > 16384 || target.Scheme != c.Origin.Scheme || target.Host != c.Origin.Host ||
		target.User != nil || target.Fragment != "" || target.RawPath != "" {
		return nil, failure{code: "m365_response"}
	}
	if content {
		id, ok := strings.CutPrefix(target.Path, c.path()+"audit/")
		if !ok || id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\") {
			return nil, failure{code: "m365_response"}
		}
	} else if target.Path != c.path()+"subscriptions/content" {
		return nil, failure{code: "m365_response"}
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
		return collector.Record[evidence]{}, failure{code: "m365_tenant"}
	}
	at, err := time.Parse(time.RFC3339Nano, item.CreationTime)
	if err != nil {
		at, err = time.Parse("2006-01-02T15:04:05.999999999", item.CreationTime)
	}
	if err != nil || at.UnixMilli() <= 0 || !ID.MatchString(item.ID) || item.Operation == "" ||
		!bounded(item.Operation) || !bounded(item.Workload) || !bounded(item.UserId) || !bounded(item.ResultStatus) {
		return collector.Record[evidence]{}, failure{code: "m365_response"}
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
			return failure{code: "m365_response"}
		}
		for _, item := range content {
			blob, err := c.validateLink(item.URI, true)
			if err != nil || item.Type != c.Feed {
				return failure{code: "m365_response"}
			}
			q := blob.Query()
			q.Set("PublisherIdentifier", c.Publisher)
			blob.RawQuery = q.Encode()
			if blobs[blob.String()] {
				continue
			}
			if len(blobs) >= 2000 {
				return failure{code: "m365_response"}
			}
			blobs[blob.String()] = true
			var items []evidence
			more, err := c.query(ctx, blob, 16<<20, &items)
			if err != nil {
				return err
			}
			if items == nil || more != "" {
				return failure{code: "m365_response"}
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
						return failure{code: "intake_rejected"}
					}
					return failure{code: "intake_unavailable", retry: true}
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
			return failure{code: "m365_response"}
		}
		q.Set("PublisherIdentifier", c.Publisher)
		target.RawQuery = q.Encode()
	}
	return failure{code: "m365_response"}
}

func checkpoint(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
}

func Collect(ctx context.Context, c Connector, dir string, now time.Time) error {
	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Tenant+"\x00"+c.Feed+"\x00"+c.IntakeURL.String())))
	state := filepath.Join(dir, "m365-"+scope)
	lock, err := collector.LockCheckpoint(state)
	if err != nil {
		return err
	}
	defer lock.Close()
	report := func(state, code string, attempt int) {
		u := *c.IntakeURL
		u.Path, u.RawPath = "/api/v1/ingest/status", ""
		_ = collector.SendReport(ctx, c.Intake, u.String(), c.Token, collector.Report{State: state, ErrorCode: code, Attempt: attempt})
	}
	cursor, err := checkpoint(state)
	if err != nil {
		report("error", "checkpoint", 1)
		return err
	}
	pause, err := checkpoint(state + ".retry")
	if err != nil {
		report("error", "checkpoint", 1)
		return err
	}
	if now.Before(pause) {
		return nil
	}
	latest := now.UTC().Truncate(time.Second).Add(-5 * time.Minute)
	if cursor.IsZero() {
		cursor = latest.Add(-time.Hour)
		if err := collector.SaveCheckpoint(state, cursor); err != nil {
			report("error", "checkpoint", 1)
			return err
		}
	}
	if cursor.After(latest) || latest.Sub(cursor) > 6*24*time.Hour {
		report("error", "checkpoint", 1)
		return errors.New("Microsoft 365 checkpoint is outside the supported feed window")
	}
	start := cursor.Add(-15 * time.Minute)
	end := cursor.Add(time.Hour)
	if end.After(latest) {
		end = latest
	}
	for attempt := 1; attempt <= 3; attempt++ {
		err = c.poll(ctx, start, end)
		if err == nil {
			if err = collector.SaveCheckpoint(state, end); err != nil {
				report("error", "checkpoint", attempt)
				return err
			}
			report("healthy", "", attempt)
			return nil
		}
		var f failure
		if !errors.As(err, &f) {
			return err
		}
		if f.delay > 10*time.Second {
			if saveErr := collector.SaveCheckpoint(state+".retry", time.Now().Add(f.delay)); saveErr != nil {
				report("error", "checkpoint", attempt)
				return saveErr
			}
			report("retrying", f.code, attempt)
			return err
		}
		if !f.retry || attempt == 3 {
			report("error", f.code, attempt)
			return err
		}
		report("retrying", f.code, attempt)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(max(time.Duration(attempt)*time.Second, f.delay)):
		}
	}
	return err
}
