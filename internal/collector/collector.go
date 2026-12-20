package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type Record[T any] struct {
	ID         string         `json:"id"`
	Normalized map[string]any `json:"event"`
	Raw        T              `json:"raw"`
}

var ErrRejected = errors.New("intake rejected a record")

type HTTPError int

func (e HTTPError) Error() string { return fmt.Sprintf("intake returned HTTP %d", e) }

func Send[T any](ctx context.Context, client *http.Client, target, token string, records []Record[T]) error {
	body, err := json.Marshal(map[string][]Record[T]{"records": records})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(req)
	if err != nil {
		return errors.New("intake connection failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return HTTPError(response.StatusCode)
	}
	var outcomes []struct {
		ID     string `json:"id"`
		Index  int    `json:"index"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&outcomes); err != nil || len(outcomes) != len(records) {
		return errors.New("intake did not acknowledge the complete batch")
	}
	for index, outcome := range outcomes {
		if outcome.Index != index || outcome.ID != records[index].ID ||
			(outcome.Status != "accepted" && outcome.Status != "duplicate") {
			return fmt.Errorf("%w at index %d", ErrRejected, index)
		}
	}
	return nil
}

func SaveCheckpoint(path string, timestamp time.Time) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".collector-checkpoint-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := fmt.Fprintln(tmp, timestamp.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func LockCheckpoint(state string) (*os.File, error) {
	lock, err := os.OpenFile(state+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock checkpoint: %w", err)
	}
	return lock, nil
}

type Report struct {
	State     string `json:"state"`
	ErrorCode string `json:"error_code,omitempty"`
	Attempt   int    `json:"attempt"`
}

func (r Report) Valid() bool {
	if r.Attempt < 1 || r.Attempt > 4 {
		return false
	}
	if r.State == "healthy" {
		return r.ErrorCode == ""
	}
	if r.State != "error" && (r.State != "retrying" || r.Attempt == 4) {
		return false
	}
	switch r.ErrorCode {
	case "entra_access", "entra_throttled", "entra_unavailable", "entra_response",
		"defender_unavailable", "defender_throttled", "defender_access", "defender_response", "defender_tenant",
		"aws_unavailable", "aws_throttled", "aws_access", "aws_response", "intake_unavailable", "intake_rejected", "checkpoint":
		return true
	default:
		return false
	}
}

func SendReport(ctx context.Context, client *http.Client, target, token string, report Report) error {
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(req)
	if err != nil {
		return errors.New("status endpoint unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return HTTPError(response.StatusCode)
	}
	return nil
}
