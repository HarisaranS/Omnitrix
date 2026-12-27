package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type benchmarkSource struct {
	Source     string   `json:"source"`
	Expected   int64    `json:"expected"`
	Stored     int64    `json:"stored"`
	Alerts     int64    `json:"alerts"`
	Duplicates int64    `json:"duplicates"`
	Missing    int64    `json:"missing"`
	Pending    int64    `json:"pending"`
	Mismatches int64    `json:"mismatches"`
	Lag        *float64 `json:"lag"`
}

type benchmarkSnapshot struct {
	Battery      *int              `json:"battery"`
	Workflow     map[string]string `json:"workflow"`
	IntakeTime   float64           `json:"intakeTime"`
	ResourceTime float64           `json:"resourceTime"`
	Started      float64           `json:"started"`
	Protected    bool              `json:"protected"`
	ResourceGaps int               `json:"resourceGaps"`
	Updated      float64           `json:"updated"`
	Status       string            `json:"status"`
	Rates        []*float64        `json:"rates"`
	Gaps         int               `json:"gaps"`
	Accepted     int64             `json:"accepted"`
	Retries      int64             `json:"retries"`
	End          int64             `json:"end"`
	Sources      []benchmarkSource `json:"sources"`
	CPU          float64           `json:"cpu"`
	Memory       int64             `json:"memory"`
	Disk         int64             `json:"disk"`
	RSS          int64             `json:"rss"`
	Pending      int64             `json:"pending"`
	Behavior     int64             `json:"behavior"`
	Errors       bool              `json:"errors"`
	Reconciled   bool              `json:"reconciled"`
}

func readBenchmarkSnapshot(r io.Reader) (benchmarkSnapshot, error) {
	const maxBytes = 32 << 10
	contents, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	var snapshot benchmarkSnapshot
	if err != nil {
		return snapshot, err
	}
	if len(contents) > maxBytes || json.Unmarshal(contents, &snapshot) != nil {
		return snapshot, errors.New("invalid benchmark snapshot")
	}
	exit, failed := strings.CutPrefix(snapshot.Status, "FAIL ")
	exitCode, exitErr := strconv.Atoi(exit)
	const lastSupportedTimestamp = 253402300799
	if (snapshot.Status != "RUNNING" && snapshot.Status != "PASS" && !(failed && exitErr == nil && exitCode > 0 && exitCode <= 255)) ||
		snapshot.Started <= 0 || snapshot.Updated < snapshot.Started || snapshot.Updated > lastSupportedTimestamp ||
		snapshot.IntakeTime < 0 || snapshot.IntakeTime > lastSupportedTimestamp ||
		snapshot.ResourceTime < 0 || snapshot.ResourceTime > lastSupportedTimestamp ||
		snapshot.Rates == nil || snapshot.Sources == nil ||
		len(snapshot.Rates) > 30 || len(snapshot.Sources) > 5 {
		return snapshot, errors.New("unexpected benchmark state")
	}
	for _, source := range snapshot.Sources {
		if !identifier.MatchString(source.Source) {
			return snapshot, errors.New("invalid benchmark source")
		}
	}
	workflow := make(map[string]string, 4)
	for _, name := range []string{"alerts", "case detail", "event search", "case workflow"} {
		if value, err := time.ParseDuration(snapshot.Workflow[name]); err == nil && value >= 0 {
			workflow[name] = value.String()
		}
	}
	snapshot.Workflow = workflow
	return snapshot, nil
}

// Only local analysts can inspect the benchmark aggregate snapshot.
func (s server) livePipeline(w http.ResponseWriter, _ *http.Request, p session) {
	if p.Tenant != "local" || p.Role != "analyst" {
		problem(w, 404, "Local monitor unavailable.")
		return
	}
	file, err := os.Open("/run/omnitrix-pipeline/snapshot.json")
	if err != nil {
		problem(w, 503, "Waiting for local benchmark telemetry.")
		return
	}
	defer file.Close()
	snapshot, err := readBenchmarkSnapshot(file)
	if err != nil {
		problem(w, 503, "Waiting for local benchmark telemetry.")
		return
	}
	reply(w, 200, snapshot)
}
