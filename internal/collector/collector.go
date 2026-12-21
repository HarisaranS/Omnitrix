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
	case "misp_access", "misp_unavailable", "misp_response", "misp_throttled", "misp_limit",
		"qradar_access", "qradar_response", "qradar_unavailable", "qradar_throttled", "qradar_scope",
		"vision_one_access", "vision_one_response", "vision_one_unavailable", "vision_one_throttled", "vision_one_scope",
		"servicenow_sir_access", "servicenow_sir_response", "servicenow_sir_unavailable", "servicenow_sir_throttled", "servicenow_sir_scope",
		"qradar_soar_access", "qradar_soar_response", "qradar_soar_unavailable", "qradar_soar_throttled", "qradar_soar_scope",
		"splunk_soar_access", "splunk_soar_response", "splunk_soar_unavailable", "splunk_soar_throttled", "splunk_soar_scope",
		"cortex_xsoar_access", "cortex_xsoar_response", "cortex_xsoar_unavailable", "cortex_xsoar_throttled", "cortex_xsoar_scope",
		"cortex_xdr_access", "cortex_xdr_response", "cortex_xdr_unavailable", "cortex_xdr_throttled",
		"sentinelone_access", "sentinelone_response", "sentinelone_unavailable", "sentinelone_throttled", "sentinelone_scope",
		"falcon_access", "falcon_response", "falcon_unavailable", "falcon_throttled", "falcon_scope",
		"sentinel_alert_response", "sentinel_access", "sentinel_response", "sentinel_unavailable", "sentinel_throttled", "sentinel_scope",
		"siem_access", "siem_response", "siem_unavailable",
		"okta_access", "okta_response", "okta_unavailable", "okta_throttled",
		"gws_access", "gws_response", "gws_unavailable", "gws_throttled", "gws_scope",
		"m365_access", "m365_response", "m365_unavailable", "m365_throttled", "m365_tenant",
		"entra_access", "entra_throttled", "entra_unavailable", "entra_response",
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
