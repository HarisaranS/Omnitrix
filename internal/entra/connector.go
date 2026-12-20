package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

var eventID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)

type signIn struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdDateTime"`
	UserID    string    `json:"userId,omitempty"`
	Status    struct {
		ErrorCode *int `json:"errorCode"`
	} `json:"status"`
}

type Connector struct {
	Graph, Intake *http.Client
	Endpoint      *url.URL
	IntakeURL     string
	IntakeToken   string
}

func (c Connector) collect(ctx context.Context, since, until time.Time) (int, error) {
	location := *c.Endpoint
	query := location.Query()
	query.Set("$top", "250")
	query.Set("$filter", fmt.Sprintf("createdDateTime ge %s and createdDateTime le %s",
		since.UTC().Format(time.RFC3339Nano), until.UTC().Format(time.RFC3339Nano)))
	location.RawQuery = query.Encode()

	delivered := 0
	visited := map[string]bool{}
	for len(visited) < 400 {
		if visited[location.String()] {
			return delivered, errors.New("Graph pagination repeated a page")
		}
		visited[location.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
		if err != nil {
			return delivered, err
		}
		response, err := c.Graph.Do(req)
		if err != nil {
			return delivered, errors.New("Graph connection failed")
		}
		var page struct {
			Events *[]signIn `json:"value"`
			Next   string    `json:"@odata.nextLink"`
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return delivered, fmt.Errorf("Graph returned HTTP %d; window will be retried on the next run", response.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(&page)
		response.Body.Close()
		if err != nil || page.Events == nil {
			return delivered, errors.New("invalid Graph response")
		}
		events := *page.Events
		if len(events) > 1000 {
			return delivered, errors.New("Graph returned an oversized page")
		}
		for start := 0; start < len(events); start += 100 {
			end := min(start+100, len(events))
			records := make([]collector.Record[signIn], 0, end-start)
			for _, item := range events[start:end] {
				if !eventID.MatchString(item.ID) || item.CreatedAt.IsZero() || item.Status.ErrorCode == nil ||
					len(item.UserID) > 256 || strings.ContainsRune(item.UserID, 0) {
					return delivered, errors.New("invalid Graph sign-in record")
				}
				status := 1
				if *item.Status.ErrorCode != 0 {
					status = 2
				}
				records = append(records, collector.Record[signIn]{
					ID: item.ID, Raw: item,
					Normalized: map[string]any{
						"schema_version": "1.3.0", "time": item.CreatedAt.UnixMilli(), "class_uid": 3002,
						"activity_id": 1, "status_id": status, "actor": item.UserID,
					},
				})
			}
			if err := collector.Send(ctx, c.Intake, c.IntakeURL, c.IntakeToken, records); err != nil {
				return delivered, err
			}
			delivered += len(records)
		}
		if page.Next == "" {
			return delivered, nil
		}
		next, err := url.Parse(page.Next)
		if err != nil || next.Scheme != c.Endpoint.Scheme || next.Host != c.Endpoint.Host || next.EscapedPath() != c.Endpoint.EscapedPath() ||
			next.User != nil || next.Fragment != "" {
			return delivered, errors.New("Graph pagination left the configured endpoint")
		}
		location = *next
	}
	return delivered, errors.New("Graph page limit reached; reduce the collection window or investigate volume")
}

func CollectWindow(ctx context.Context, c Connector, state string, now time.Time) error {
	lock, err := collector.LockCheckpoint(state)
	if err != nil {
		return err
	}
	defer lock.Close()
	latest := now.Add(-5 * time.Minute).UTC()
	cursor := latest.Add(-time.Hour)
	if data, err := os.ReadFile(state); err == nil {
		cursor, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
		if err != nil || cursor.After(latest) {
			return errors.New("checkpoint is invalid or ahead of the collection clock")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	until := cursor.Add(time.Hour)
	if until.After(latest) {
		until = latest
	}
	count, err := c.collect(ctx, cursor.Add(-time.Hour), until)
	if err != nil {
		return err
	}
	if err := collector.SaveCheckpoint(state, until); err != nil {
		return err
	}
	log.Printf("Entra window delivered %d records through %s", count, until.Format(time.RFC3339))
	return nil
}
