package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBenchmarkSnapshot(t *testing.T) {
	const fixture = `{"status":"FAIL 1","started":100,"updated":200,"rates":[null,50],
		"workflow":{"alerts":"11ms","event search":"private value","private":"1s"},
		"sources":[{"source":"entra","expected":1,"stored":1,"private":"detail"}],
		"private":"top-level"}`
	snapshot, err := readBenchmarkSnapshot(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status != "FAIL 1" || len(snapshot.Rates) != 2 || snapshot.Rates[0] != nil ||
		len(snapshot.Workflow) != 1 || snapshot.Workflow["alerts"] != "11ms" {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	data, err := json.Marshal(snapshot)
	if err != nil || strings.Contains(string(data), "private") {
		t.Fatalf("snapshot projection failed: %v", err)
	}
	for _, invalid := range []string{
		fixture + strings.Repeat(" ", 32<<10),
		strings.Replace(fixture, `"FAIL 1"`, `"unknown"`, 1),
		strings.Replace(fixture, `"rates":[null,50]`, `"rates":null`, 1),
		strings.Replace(fixture, `"source":"entra"`, `"source":"not a source ID"`, 1),
	} {
		if _, err := readBenchmarkSnapshot(strings.NewReader(invalid)); err == nil {
			t.Fatal("accepted an invalid snapshot")
		}
	}
}
