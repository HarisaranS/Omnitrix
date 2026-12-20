package defender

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
	"strconv"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/oauth2"
)

type Connector struct {
	Graph, Intake       *http.Client
	Endpoint, IntakeURL *url.URL
	Tenant, IntakeToken string
}

type pollError struct {
	code  string
	retry bool
	delay time.Duration
}

func (e pollError) Error() string { return e.code }

func throttleDelay(header string) time.Duration {
	if seconds, err := strconv.ParseInt(header, 10, 32); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(header); err == nil {
		return max(time.Until(date), 0)
	}
	return 0
}

func (c Connector) collect(ctx context.Context, from, to time.Time) error {
	target := *c.Endpoint
	q := target.Query()
	q.Set("$filter", "serviceSource eq '"+ServiceSource+"' and lastUpdateDateTime ge "+from.Format(time.RFC3339Nano)+" and lastUpdateDateTime le "+to.Format(time.RFC3339Nano))
	q.Set("$top", "25")
	target.RawQuery = q.Encode()
	seen := map[string]bool{}
	for range 200 {
		if seen[target.String()] {
			return pollError{code: "defender_response"}
		}
		seen[target.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return pollError{code: "defender_response"}
		}
		req.Header.Set("Accept", "application/json")
		response, err := c.Graph.Do(req)
		if err != nil {
			var oauth *oauth2.RetrieveError
			if errors.As(err, &oauth) && oauth.Response != nil && oauth.Response.StatusCode >= 400 && oauth.Response.StatusCode < 500 {
				if oauth.Response.StatusCode == 429 {
					return pollError{"defender_throttled", true, throttleDelay(oauth.Response.Header.Get("Retry-After"))}
				}
				return pollError{code: "defender_access"}
			}
			return pollError{code: "defender_unavailable", retry: true}
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			switch {
			case response.StatusCode == 429:
				return pollError{"defender_throttled", true, throttleDelay(response.Header.Get("Retry-After"))}
			case response.StatusCode >= 500 || response.StatusCode == 408:
				return pollError{"defender_unavailable", true, throttleDelay(response.Header.Get("Retry-After"))}
			case response.StatusCode == 401 || response.StatusCode == 403:
				return pollError{code: "defender_access"}
			default:
				return pollError{code: "defender_response"}
			}
		}
		var page struct {
			Value *[]graphAlert
			Next  string `json:"@odata.nextLink"`
		}
		const maxPageBytes = 8 << 20
		data, err := io.ReadAll(io.LimitReader(response.Body, maxPageBytes+1))
		response.Body.Close()
		if err != nil {
			return pollError{code: "defender_unavailable", retry: true}
		}
		if len(data) > maxPageBytes || json.Unmarshal(data, &page) != nil || page.Value == nil || len(*page.Value) > 100 || len(page.Next) > 16384 {
			return pollError{code: "defender_response"}
		}
		records := make([]collector.Record[Evidence], 0, len(*page.Value))
		for _, item := range *page.Value {
			if !strings.EqualFold(item.TenantID, c.Tenant) || item.ServiceSource != ServiceSource {
				return pollError{code: "defender_tenant"}
			}
			// Graph can return a row that changed during pagination. Visit its
			// newer revision in a later window rather than advancing past it.
			if item.Updated.After(to) {
				continue
			}
			e := item.projection()
			if !e.Valid() || item.Created.IsZero() {
				return pollError{code: "defender_response"}
			}
			projection, err := json.Marshal(e)
			if err != nil {
				return pollError{code: "defender_response"}
			}
			actor := ""
			if len(e.Devices) > 0 {
				actor = e.Devices[0].ID
				if actor == "" {
					actor = e.Devices[0].Name
				}
			}
			activity := 1
			if item.Updated.After(item.Created) {
				activity = 2
			}
			status := 1
			if strings.EqualFold(e.Status, "resolved") {
				status = 4
			}
			records = append(records, collector.Record[Evidence]{
				ID: fmt.Sprintf("defender-%x", sha256.Sum256(projection)), Raw: e,
				Normalized: map[string]any{"schema_version": "1.3.0", "time": e.UpdatedAt.UnixMilli(), "class_uid": FindingClass,
					"activity_id": activity, "status_id": status, "actor": actor, "message": e.Title, "endpoint": e},
			})
		}
		for offset := 0; offset < len(records); offset += 20 {
			if err := collector.Send(ctx, c.Intake, c.IntakeURL.String(), c.IntakeToken, records[offset:min(offset+20, len(records))]); err != nil {
				var status collector.HTTPError
				if errors.Is(err, collector.ErrRejected) || (errors.As(err, &status) && status < 500 && status != 429 && status != 408) {
					return pollError{code: "intake_rejected"}
				}
				return pollError{code: "intake_unavailable", retry: true}
			}
		}
		if page.Next == "" {
			return nil
		}
		next, err := url.Parse(page.Next)
		if err != nil || next.Scheme != c.Endpoint.Scheme || next.Host != c.Endpoint.Host ||
			next.EscapedPath() != c.Endpoint.EscapedPath() || next.User != nil || next.Fragment != "" {
			return pollError{code: "defender_response"}
		}
		target = *next
	}
	return pollError{code: "defender_response"}
}

func readCheckpoint(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
}

func CollectWindow(ctx context.Context, c Connector, state string, now time.Time) error {
	lock, err := collector.LockCheckpoint(state)
	if err != nil {
		return pollError{code: "checkpoint"}
	}
	defer lock.Close()
	report := func(state, code string, attempt int) error {
		target := *c.IntakeURL
		target.Path = "/api/v1/ingest/status"
		target.RawPath = ""
		return collector.SendReport(ctx, c.Intake, target.String(), c.IntakeToken, collector.Report{State: state, ErrorCode: code, Attempt: attempt})
	}
	checkpointError := func() error { _ = report("error", "checkpoint", 1); return pollError{code: "checkpoint"} }
	retryAt, err := readCheckpoint(state + ".retry")
	if err != nil {
		return checkpointError()
	}
	if now.Before(retryAt) {
		return nil
	}
	cursor, err := readCheckpoint(state)
	if err != nil {
		return checkpointError()
	}
	latest := now.UTC().Add(-3 * time.Minute).Truncate(time.Second)
	if cursor.IsZero() {
		cursor = latest.Add(-30 * time.Minute)
	}
	if cursor.After(latest) {
		return checkpointError()
	}
	end := minTime(cursor.Add(30*time.Minute), latest)
	for attempt := 1; attempt <= 4; attempt++ {
		err := c.collect(ctx, cursor.Add(-10*time.Minute), end)
		if err == nil {
			if err = collector.SaveCheckpoint(state, end); err != nil {
				return checkpointError()
			}
			return report("healthy", "", attempt)
		}
		f := pollError{code: "defender_unavailable", retry: true}
		_ = errors.As(err, &f)
		if !f.retry || attempt == 4 {
			if f.delay > 0 {
				if err := collector.SaveCheckpoint(state+".retry", time.Now().Add(f.delay)); err != nil {
					return checkpointError()
				}
			}
			_ = report("error", f.code, attempt)
			return f
		}
		_ = report("retrying", f.code, attempt)
		delay := max(time.Duration(1<<attempt)*time.Second, f.delay)
		if delay > 20*time.Second {
			if err := collector.SaveCheckpoint(state+".retry", time.Now().Add(delay)); err != nil {
				return checkpointError()
			}
			return f
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return pollError{code: "defender_unavailable"}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
