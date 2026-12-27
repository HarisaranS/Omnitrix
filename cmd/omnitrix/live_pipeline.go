package main

import (
	"encoding/json"
	"net/http"
	"os"
)

// The local compose overlay exposes only sanitized aggregates, never the cluster.
func (s server) livePipeline(w http.ResponseWriter, _ *http.Request, p session) {
	w.Header().Set("Cache-Control", "no-store")
	if p.Tenant != "local" || p.Role != "analyst" {
		problem(w, 404, "Local monitor unavailable.")
		return
	}
	data, err := os.ReadFile("/run/omnitrix-pipeline/snapshot.json")
	if err != nil || len(data) > 32768 || !json.Valid(data) {
		problem(w, 503, "Waiting for local benchmark telemetry.")
		return
	}
	reply(w, 200, json.RawMessage(data))
}
