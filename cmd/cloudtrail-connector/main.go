package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

var (
	accountID = regexp.MustCompile(`^[0-9]{12}$`)
	regionID  = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$`)
	eventID   = regexp.MustCompile(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
	eventName = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,256}$`)
)

type failure struct {
	code  string
	retry bool
}

func (f failure) Error() string { return f.code }

type poller struct {
	aws                           func(context.Context, ...string) ([]byte, error)
	client                        *http.Client
	target                        *url.URL
	token, account, region, state string
}

type trailEvent struct {
	ID        string    `json:"eventID"`
	Time      time.Time `json:"eventTime"`
	Name      string    `json:"eventName"`
	Service   string    `json:"eventSource"`
	Region    string    `json:"awsRegion"`
	Account   string    `json:"recipientAccountId,omitempty"`
	ErrorCode string    `json:"errorCode,omitempty"`
	Identity  struct {
		ARN       string `json:"arn,omitempty"`
		Principal string `json:"principalId,omitempty"`
		Type      string `json:"type,omitempty"`
	} `json:"userIdentity"`
	Response struct {
		ConsoleLogin string `json:"ConsoleLogin,omitempty"`
	} `json:"responseElements"`
}

func normalize(id, raw string) (collector.Record[trailEvent], error) {
	var item trailEvent
	if err := json.Unmarshal([]byte(raw), &item); err != nil || !eventID.MatchString(id) || id != item.ID ||
		item.Time.IsZero() || !eventName.MatchString(item.Name) || !eventName.MatchString(item.Service) {
		return collector.Record[trailEvent]{}, failure{"aws_response", false}
	}
	actor := item.Identity.ARN
	if actor == "" {
		actor = item.Identity.Principal
	}
	if len(actor) > 256 || strings.ContainsRune(actor, 0) {
		actor = ""
	}
	class, activity, status := 6003, 0, 1
	if item.ErrorCode != "" {
		status = 2
	}
	if item.Service == "signin.amazonaws.com" && item.Name == "ConsoleLogin" {
		class, activity = 3002, 1
		switch item.Response.ConsoleLogin {
		case "Failure":
			status = 2
		case "Success":
		default:
			if item.ErrorCode == "" {
				status = 0
			}
		}
	}
	return collector.Record[trailEvent]{ID: id, Raw: item, Normalized: map[string]any{
		"schema_version": "1.3.0", "time": item.Time.UnixMilli(), "class_uid": class,
		"activity_id": activity, "status_id": status, "actor": actor,
		"message": item.Service + " " + item.Name,
	}}, nil
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (p poller) collect(ctx context.Context, start, end time.Time) error {
	var identity struct{ Account string }
	ident, err := p.aws(ctx, "sts", "get-caller-identity")
	if err != nil {
		return err
	}
	if json.Unmarshal(ident, &identity) != nil || identity.Account != p.account {
		return failure{"aws_access", false}
	}
	input := struct {
		StartTime  string
		EndTime    string
		MaxResults int
		NextToken  string `json:",omitempty"`
	}{start.Format(time.RFC3339), end.Format(time.RFC3339), 50, ""}
	seen := map[string]bool{}
	for range 200 {
		payload, err := json.Marshal(input)
		if err != nil {
			return failure{"aws_response", false}
		}
		output, err := p.aws(ctx, "cloudtrail", "lookup-events", "--no-paginate", "--cli-input-json", string(payload))
		if err != nil {
			return err
		}
		var page struct {
			Events    *[]struct{ EventId, CloudTrailEvent string }
			NextToken string
		}
		if json.Unmarshal(output, &page) != nil || page.Events == nil || len(*page.Events) > 50 || len(page.NextToken) > 16384 {
			return failure{"aws_response", true}
		}
		records := make([]collector.Record[trailEvent], 0, len(*page.Events))
		for _, item := range *page.Events {
			record, err := normalize(item.EventId, item.CloudTrailEvent)
			if err != nil {
				return err
			}
			records = append(records, record)
		}
		if len(records) > 0 {
			if err := collector.Send(ctx, p.client, p.target.String(), p.token, records); err != nil {
				var status collector.HTTPError
				if errors.Is(err, collector.ErrRejected) ||
					(errors.As(err, &status) && status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout) {
					return failure{"intake_rejected", false}
				}
				return failure{"intake_unavailable", true}
			}
		}
		if page.NextToken == "" {
			return nil
		}
		if seen[page.NextToken] {
			return failure{"aws_response", true}
		}
		seen[page.NextToken] = true
		input.NextToken = page.NextToken
		if err := wait(ctx, 600*time.Millisecond); err != nil {
			return err
		}
	}
	return failure{"aws_response", false}
}

func (p poller) report(ctx context.Context, report collector.Report) error {
	target := *p.target
	target.Path = "/api/v1/ingest/status"
	err := collector.SendReport(ctx, p.client, target.String(), p.token, report)
	if err != nil {
		log.Printf("CloudTrail status delivery failed (%s, attempt %d): %v", report.State, report.Attempt, err)
	}
	return err
}

func (p poller) run(ctx context.Context, now time.Time) error {
	lock, err := collector.LockCheckpoint(p.state)
	if err != nil {
		// A concurrently running poll owns this source and reports its own status.
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = p.report(ctx, collector.Report{State: "error", ErrorCode: "checkpoint", Attempt: 1})
		}
		return err
	}
	defer lock.Close()
	latest := now.UTC().Truncate(time.Second).Add(-5 * time.Minute)
	cursor := latest.Add(-15 * time.Minute)
	if data, err := os.ReadFile(p.state); err == nil {
		cursor, err = time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if err != nil || cursor.After(latest) || cursor.Before(latest.Add(-89*24*time.Hour)) {
			_ = p.report(ctx, collector.Report{State: "error", ErrorCode: "checkpoint", Attempt: 1})
			return errors.New("invalid CloudTrail checkpoint or checkpoint outside CloudTrail history")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = p.report(ctx, collector.Report{State: "error", ErrorCode: "checkpoint", Attempt: 1})
		return err
	}
	end := cursor.Add(15 * time.Minute)
	if end.After(latest) {
		end = latest
	}
	start := cursor.Add(-15 * time.Minute)
	for attempt := 1; ; attempt++ {
		// Leave time for a final status report even when a long window exhausts its budget.
		work, cancel := context.WithTimeout(ctx, 75*time.Second)
		err := p.collect(work, start, end)
		cancel()
		if err == nil {
			if err := collector.SaveCheckpoint(p.state, end); err != nil {
				_ = p.report(ctx, collector.Report{State: "error", ErrorCode: "checkpoint", Attempt: attempt})
				return err
			}
			return p.report(ctx, collector.Report{State: "healthy", Attempt: attempt})
		}
		fault := failure{"aws_unavailable", true}
		_ = errors.As(err, &fault)
		state := "retrying"
		if !fault.retry || attempt == 4 {
			state = "error"
		}
		_ = p.report(ctx, collector.Report{State: state, ErrorCode: fault.code, Attempt: attempt})
		if state == "error" {
			return fault
		}
		log.Printf("CloudTrail %s on attempt %d; retrying window", fault.code, attempt)
		if err := wait(ctx, time.Duration(1<<attempt)*time.Second); err != nil {
			return err
		}
	}
}

func run() error {
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	token, secretErr := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if secretErr != nil {
		return secretErr
	}
	account, region, state := os.Getenv("CLOUDTRAIL_ACCOUNT_ID"), os.Getenv("AWS_REGION"), os.Getenv("CLOUDTRAIL_CHECKPOINT_FILE")
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.EscapedPath() != "/api/v1/ingest/events" || target.RawQuery != "" || target.Fragment != "" ||
		len(token) < 32 || len(token) > 256 || !accountID.MatchString(account) || !regionID.MatchString(region) || state == "" {
		return errors.New("configure CloudTrail account, AWS region, checkpoint, collector token and HTTPS intake URL")
	}
	aws, err := exec.LookPath("aws")
	if err != nil {
		return errors.New("AWS CLI is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p := poller{client: client, target: target, token: token, account: account, region: region, state: state}
	p.aws = func(ctx context.Context, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		args = append(args, "--region", p.region, "--output", "json")
		cmd := exec.CommandContext(ctx, aws, args...)
		cmd.Env = append(os.Environ(), "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off")
		out, err := cmd.Output()
		if err == nil && len(out) <= 8<<20 {
			return out, nil
		}
		if err == nil {
			return nil, failure{"aws_response", false}
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			reason := string(exit.Stderr)
			switch {
			case strings.Contains(reason, "Throttl") || strings.Contains(reason, "TooManyRequests"):
				return nil, failure{"aws_throttled", true}
			case strings.Contains(reason, "AccessDenied") || strings.Contains(reason, "Unable to locate credentials") ||
				strings.Contains(reason, "UnrecognizedClient") || strings.Contains(reason, "ExpiredToken") ||
				strings.Contains(reason, "Unauthorized") || strings.Contains(reason, "InvalidClientTokenId"):
				return nil, failure{"aws_access", false}
			}
		}
		return nil, failure{"aws_unavailable", true}
	}
	if err := p.run(ctx, time.Now()); err != nil {
		return fmt.Errorf("CloudTrail collection: %w", err)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
