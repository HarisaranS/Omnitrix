// Package misp pulls curated indicators from MISP's native attribute search API.
package misp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/threatintel"
)

const (
	pageSize      = 100
	maxPages      = 64
	maxPageBytes  = 2 << 20
	maxRetryDelay = 24 * time.Hour
)

type Connector struct {
	API                *http.Client
	MISP, Omnitrix     *url.URL
	APIKey, Token, Tag string
	StateDirectory     string
}

type attribute struct {
	ID      json.Number     `json:"id"`
	Type    string          `json:"type"`
	Value   string          `json:"value"`
	ToIDS   json.RawMessage `json:"to_ids"`
	Deleted json.RawMessage `json:"deleted"`
}

func indicator(a attribute) (threatintel.Indicator, bool) {
	switch string(a.ToIDS) {
	case "true", "1", `"1"`:
	default:
		return threatintel.Indicator{}, false
	}
	switch string(a.Deleted) {
	case "", "false", "0", `"0"`:
	default:
		return threatintel.Indicator{}, false
	}
	kind, value := a.Type, a.Value
	switch a.Type {
	case "hostname":
		kind = "domain"
	case "ip-src", "ip-dst":
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || addr.Zone() != "" {
			return threatintel.Indicator{}, false
		}
		addr = addr.Unmap()
		kind, value = "ipv6", addr.String()
		if addr.Is4() {
			kind = "ipv4"
		}
	}
	canonical := threatintel.Canonical(kind, value)
	return threatintel.Indicator{Kind: kind, Value: canonical}, canonical != ""
}

func retryDelay(value string) time.Duration {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		return time.Duration(min(seconds, int64(maxRetryDelay/time.Second))) * time.Second
	}
	if then, err := http.ParseTime(value); err == nil {
		return min(max(0, time.Until(then)), maxRetryDelay)
	}
	return 0
}

func upstreamFailure(status int, delay string) collector.PollFailure {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return collector.PollFailure{Code: "misp_access"}
	case status == http.StatusTooManyRequests:
		return collector.PollFailure{Code: "misp_throttled", Retry: true, Delay: retryDelay(delay)}
	case status >= 500 || status == http.StatusRequestTimeout:
		return collector.PollFailure{Code: "misp_unavailable", Retry: true, Delay: retryDelay(delay)}
	default:
		return collector.PollFailure{Code: "misp_response"}
	}
}

func readPageNumber(headers http.Header, name string, fallback, limit int) (int, bool) {
	if raw := headers.Get(name); raw != "" {
		count, err := strconv.Atoi(raw)
		return count, err == nil && count >= 0 && count <= limit
	}
	return fallback, true
}

func (c Connector) search(ctx context.Context, page int) ([]attribute, int, int, error) {
	body, err := json.Marshal(map[string]any{
		"returnFormat": "json", "tags": []string{c.Tag}, "published": true, "to_ids": true,
		"deleted": false, "withAttachments": false, "enforceWarninglist": true, "page": page, "limit": pageSize,
	})
	if err != nil {
		return nil, 0, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.MISP.JoinPath("attributes", "restSearch").String(), bytes.NewReader(body))
	if err != nil {
		return nil, 0, 0, collector.PollFailure{Code: "misp_response"}
	}
	req.Header.Set("Authorization", c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := c.API.Do(req)
	if err != nil {
		return nil, 0, 0, collector.PollFailure{Code: "misp_unavailable", Retry: true}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, 0, 0, upstreamFailure(response.StatusCode, response.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPageBytes+1))
	if err != nil {
		return nil, 0, 0, collector.PollFailure{Code: "misp_unavailable", Retry: true}
	}
	var bodyResult struct {
		Response struct {
			Attributes []attribute `json:"Attribute"`
		} `json:"response"`
	}
	limit, okLimit := readPageNumber(response.Header, "X-Result-Page-Limit", pageSize, pageSize)
	skipped, okSkipped := readPageNumber(response.Header, "X-Skipped-Elements-Count", 0, limit)
	if len(data) > maxPageBytes || json.Unmarshal(data, &bodyResult) != nil || bodyResult.Response.Attributes == nil ||
		!okLimit || limit == 0 || !okSkipped || len(bodyResult.Response.Attributes)+skipped > limit {
		return nil, 0, 0, collector.PollFailure{Code: "misp_response"}
	}
	return bodyResult.Response.Attributes, limit, skipped, nil
}

func (c Connector) fetch(ctx context.Context) ([]threatintel.Indicator, error) {
	items := []threatintel.Indicator{}
	seen := make(map[threatintel.Indicator]bool)
	attributes := make(map[int64]bool)
	firstLimit := 0
	for page := 1; page <= maxPages; page++ {
		rows, limit, skipped, err := c.search(ctx, page)
		if err != nil {
			return nil, err
		}
		if firstLimit == 0 {
			firstLimit = limit
		}
		if limit != firstLimit {
			return nil, collector.PollFailure{Code: "misp_response", Retry: true}
		}
		for _, row := range rows {
			id, err := row.ID.Int64()
			if err != nil || id < 1 || attributes[id] {
				return nil, collector.PollFailure{Code: "misp_response", Retry: true}
			}
			attributes[id] = true
			item, ok := indicator(row)
			if ok && !seen[item] {
				seen[item] = true
				items = append(items, item)
				if len(items) > threatintel.MISPIndicatorLimit {
					return nil, collector.PollFailure{Code: "misp_limit"}
				}
			}
		}
		if len(rows)+skipped < limit {
			slices.SortFunc(items, func(a, b threatintel.Indicator) int {
				if a.Kind != b.Kind {
					return strings.Compare(a.Kind, b.Kind)
				}
				return strings.Compare(a.Value, b.Value)
			})
			return items, nil
		}
	}
	return nil, collector.PollFailure{Code: "misp_limit"}
}

func (c Connector) publish(ctx context.Context, snapshot threatintel.MISPSnapshot) error {
	body, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Omnitrix.String(), bytes.NewReader(body))
	if err != nil {
		return collector.PollFailure{Code: "intake_rejected"}
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	response, err := c.API.Do(req)
	if err != nil {
		return collector.PollFailure{Code: "intake_unavailable", Retry: true}
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNoContent:
		return nil
	case response.StatusCode >= 500 || response.StatusCode == http.StatusTooManyRequests:
		return collector.PollFailure{Code: "intake_unavailable", Retry: true, Delay: retryDelay(response.Header.Get("Retry-After"))}
	default:
		return collector.PollFailure{Code: "intake_rejected"}
	}
}

func (c Connector) Sync(ctx context.Context, started time.Time) error {
	lockPath := filepath.Join(c.StateDirectory, "misp")
	lock, err := collector.LockCheckpoint(lockPath)
	if err != nil {
		return err
	}
	defer lock.Close()
	status := *c.Omnitrix
	status.Path, status.RawPath = "/api/v1/ingest/status", ""
	report := func(state, code string, attempt int) error {
		return collector.SendReport(ctx, c.API, status.String(), c.Token, collector.Report{State: state, ErrorCode: code, Attempt: attempt})
	}
	pausePath := lockPath + ".retry"
	if data, err := os.ReadFile(pausePath); err == nil {
		resume, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
		if err != nil {
			_ = report("error", "checkpoint", 1)
			return errors.New("invalid MISP retry deadline")
		}
		if started.Before(resume) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = report("error", "checkpoint", 1)
		return errors.New("could not read MISP retry deadline")
	}

	snapshot := threatintel.MISPSnapshot{StartedAt: started.UTC().Truncate(time.Microsecond)}
	for attempt := 1; attempt <= 3; attempt++ {
		if snapshot.Indicators == nil {
			snapshot.Indicators, err = c.fetch(ctx)
		}
		if err == nil {
			err = c.publish(ctx, snapshot)
		}
		if err == nil {
			return report("healthy", "", attempt)
		}
		var failure collector.PollFailure
		if !errors.As(err, &failure) {
			return err
		}
		if failure.Delay > 10*time.Second {
			if saveErr := collector.SaveCheckpoint(pausePath, time.Now().Add(failure.Delay)); saveErr != nil {
				_ = report("error", "checkpoint", attempt)
				return saveErr
			}
			_ = report("retrying", failure.Code, attempt)
			return failure
		}
		if !failure.Retry || attempt == 3 {
			_ = report("error", failure.Code, attempt)
			return failure
		}
		_ = report("retrying", failure.Code, attempt)
		timer := time.NewTimer(max(failure.Delay, time.Duration(attempt)*time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		// Keep an already fetched snapshot for retries to Omnitrix.
		err = nil
	}
	return nil
}
