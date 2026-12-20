package siem

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

type Pull struct {
	Mode, Search, User, Secret, Token string
	Origin, IntakeURL                 *url.URL
	Client                            *http.Client
}
type Row struct {
	ID      string `json:"event_id"`
	Time    string `json:"event_time"`
	Actor   string `json:"actor"`
	Message string `json:"message"`
	Action  string `json:"action"`
}

const maxRows = 1000
const maxBody = 8 << 20

func (p Pull) poll(ctx context.Context, from, to time.Time) error {
	var endpoint, media string
	var body io.Reader
	switch p.Mode {
	case "splunk":
		endpoint, media = "/services/search/v2/jobs/export", "application/x-www-form-urlencoded"
		body = strings.NewReader(url.Values{"search": {"| savedsearch \"" + p.Search + "\""}, "earliest_time": {from.Format(time.RFC3339)}, "latest_time": {to.Format(time.RFC3339)}, "output_mode": {"json"}}.Encode())
	case "wazuh":
		endpoint, media = "/wazuh-findings-v5-*/_search", "application/json"
		data, err := json.Marshal(map[string]any{"size": maxRows, "track_total_hits": true, "_source": []string{"@timestamp", "event.action", "user.name", "message"},
			"query": map[string]any{"range": map[string]any{"@timestamp": map[string]string{"gte": from.Format(time.RFC3339), "lt": to.Format(time.RFC3339)}}}})
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	default:
		return collector.PollFailure{Code: "siem_response"}
	}
	target := p.Origin.ResolveReference(&url.URL{Path: endpoint})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", media)
	if p.Mode == "splunk" {
		req.Header.Set("Authorization", "Bearer "+p.Secret)
	} else {
		req.SetBasicAuth(p.User, p.Secret)
	}
	res, err := p.Client.Do(req)
	if err != nil {
		return collector.PollFailure{Code: "siem_unavailable", Retry: true}
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		return collector.PollFailure{Code: "siem_access"}
	case res.StatusCode == 429 || res.StatusCode >= 500:
		return collector.PollFailure{Code: "siem_unavailable", Retry: true}
	case res.StatusCode != 200:
		return collector.PollFailure{Code: "siem_response"}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return collector.PollFailure{Code: "siem_unavailable", Retry: true}
	}
	if len(data) > maxBody {
		return collector.PollFailure{Code: "siem_response"}
	}
	var rows []Row
	if p.Mode == "splunk" {
		rows, err = splunk(data)
	} else {
		rows, err = wazuh(data)
	}
	if err != nil {
		return err
	}
	batch := make([]collector.Record[Row], 0, len(rows))
	for _, row := range rows {
		record, err := p.normalize(row)
		if err != nil {
			return err
		}
		batch = append(batch, record)
	}
	for i := 0; i < len(batch); i += 20 {
		if err := collector.Send(ctx, p.Client, p.IntakeURL.String(), p.Token, batch[i:min(i+20, len(batch))]); err != nil {
			var status collector.HTTPError
			if errors.Is(err, collector.ErrRejected) || (errors.As(err, &status) && status < 500 && status != 429 && status != 408) {
				return collector.PollFailure{Code: "intake_rejected"}
			}
			return collector.PollFailure{Code: "intake_unavailable", Retry: true}
		}
	}
	return nil
}

func splunk(data []byte) ([]Row, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 128<<10)
	var rows []Row
	for scanner.Scan() {
		var item struct {
			Preview  bool
			Result   *Row
			Messages []struct{ Type string }
		}
		if json.Unmarshal(scanner.Bytes(), &item) != nil || item.Preview {
			return nil, collector.PollFailure{Code: "siem_response"}
		}
		for _, msg := range item.Messages {
			if msg.Type == "ERROR" || msg.Type == "FATAL" || msg.Type == "WARN" {
				return nil, collector.PollFailure{Code: "siem_response"}
			}
		}
		if item.Result != nil {
			rows = append(rows, *item.Result)
		}
		if len(rows) > maxRows {
			return nil, collector.PollFailure{Code: "siem_response"}
		}
	}
	if scanner.Err() != nil {
		return nil, collector.PollFailure{Code: "siem_response"}
	}
	return rows, nil
}
func wazuh(data []byte) ([]Row, error) {
	var response struct {
		TimedOut bool                 `json:"timed_out"`
		Shards   struct{ Failed int } `json:"_shards"`
		Hits     struct {
			Total struct {
				Value    int
				Relation string
			}
			Hits []struct {
				ID     string `json:"_id"`
				Index  string `json:"_index"`
				Source struct {
					Time    string `json:"@timestamp"`
					Event   struct{ Action string }
					User    struct{ Name string }
					Message string
				} `json:"_source"`
			}
		}
	}
	if json.Unmarshal(data, &response) != nil || response.TimedOut || response.Shards.Failed != 0 || response.Hits.Total.Relation != "eq" ||
		response.Hits.Total.Value != len(response.Hits.Hits) || len(response.Hits.Hits) > maxRows {
		return nil, collector.PollFailure{Code: "siem_response"}
	}
	rows := make([]Row, 0, len(response.Hits.Hits))
	for _, hit := range response.Hits.Hits {
		if hit.ID == "" || hit.Index == "" {
			return nil, collector.PollFailure{Code: "siem_response"}
		}
		rows = append(rows, Row{hit.Index + "/" + hit.ID, hit.Source.Time, hit.Source.User.Name, hit.Source.Message, hit.Source.Event.Action})
	}
	return rows, nil
}

func (p Pull) normalize(row Row) (collector.Record[Row], error) {
	var none collector.Record[Row]
	at, err := time.Parse(time.RFC3339Nano, row.Time)
	if err != nil || at.UnixMilli() <= 0 || at.UnixMilli() > 253402300799999 || row.ID == "" || len(row.ID) > 512 ||
		len(row.Actor) > 256 || len(row.Message) > 4096 || len(row.Action) > 256 || strings.ContainsFunc(row.ID+row.Actor+row.Action, unicode.IsControl) ||
		strings.ContainsRune(row.Message, 0) {
		return none, collector.PollFailure{Code: "siem_response"}
	}
	row.Time = at.UTC().Format(time.RFC3339Nano)
	if row.Message == "" {
		row.Message = p.Mode + " event"
	}
	class, activity, status := 990005, 0, 0
	if row.Action == "authentication-failure" {
		class, activity, status = 3002, 1, 2
	}
	id := fmt.Sprintf("%s-%x", p.Mode, sha256.Sum256([]byte(p.Origin.String()+"\x00"+row.ID)))
	return collector.Record[Row]{ID: id, Raw: row, Normalized: map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(), "class_uid": class,
		"activity_id": activity, "status_id": status, "actor": row.Actor, "message": row.Message}}, nil
}

func Collect(ctx context.Context, p Pull, dir string, now time.Time) error {
	return collector.PollWindow(ctx, collector.Window{Namespace: p.Mode, Scope: p.Origin.String() + "\x00" + p.Search,
		Directory: dir, URL: p.IntakeURL, Intake: p.Client, Token: p.Token, Lag: 2 * time.Minute, Overlap: 2 * time.Minute,
		Step: 5 * time.Minute, MaxAge: 30 * 24 * time.Hour}, now, p.poll)
}
