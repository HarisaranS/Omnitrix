package collector

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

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

type Window struct {
	Namespace, Scope, Directory, Token string
	Intake                             *http.Client
	URL                                *url.URL
	Lag, Overlap, MaxAge, Step         time.Duration
}

type PollFailure struct {
	Code  string
	Retry bool
	Delay time.Duration
}

func (f PollFailure) Error() string { return f.Code }

func PollWindow(ctx context.Context, c Window, now time.Time, poll func(context.Context, time.Time, time.Time) error) error {
	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Scope+"\x00"+c.URL.String())))
	state := filepath.Join(c.Directory, c.Namespace+"-"+scope)
	lock, err := LockCheckpoint(state)
	if err != nil {
		return err
	}
	defer lock.Close()
	report := func(state, code string, attempt int) {
		u := *c.URL
		u.Path, u.RawPath = "/api/v1/ingest/status", ""
		_ = SendReport(ctx, c.Intake, u.String(), c.Token, Report{State: state, ErrorCode: code, Attempt: attempt})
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
	latest := now.UTC().Truncate(time.Second).Add(-c.Lag)
	if cursor.IsZero() {
		cursor = latest.Add(-time.Hour)
		if err := SaveCheckpoint(state, cursor); err != nil {
			report("error", "checkpoint", 1)
			return err
		}
	}
	if cursor.After(latest) || latest.Sub(cursor) > c.MaxAge {
		report("error", "checkpoint", 1)
		return errors.New("audit checkpoint is outside the supported feed window")
	}
	start := cursor.Add(-c.Overlap)
	step := c.Step
	if step <= 0 {
		step = time.Hour
	}
	end := cursor.Add(step)
	if end.After(latest) {
		end = latest
	}
	for attempt := 1; attempt <= 3; attempt++ {
		err = poll(ctx, start, end)
		if err == nil {
			if err = SaveCheckpoint(state, end); err != nil {
				report("error", "checkpoint", attempt)
				return err
			}
			report("healthy", "", attempt)
			return nil
		}
		var f PollFailure
		if !errors.As(err, &f) {
			return err
		}
		if f.Delay > 10*time.Second {
			if saveErr := SaveCheckpoint(state+".retry", time.Now().Add(f.Delay)); saveErr != nil {
				report("error", "checkpoint", attempt)
				return saveErr
			}
			report("retrying", f.Code, attempt)
			return err
		}
		if !f.Retry || attempt == 3 {
			report("error", f.Code, attempt)
			return err
		}
		report("retrying", f.Code, attempt)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(max(time.Duration(attempt)*time.Second, f.Delay)):
		}
	}
	return err
}
