package main

import "testing"

func TestConsoleReturn(t *testing.T) {
	for _, page := range []string{"dashboard", "alerts", "notifications", "cases", "events", "assets", "vulnerabilities", "automation", "rules", "setup", "intel", "operations", "compliance"} {
		want := "/?page=" + page + "&tenant=local"
		if got := evidenceReturn(want + "&return_to=https://invalid.example"); got != want {
			t.Errorf("return %q, want %q", got, want)
		}
	}
	for _, raw := range []string{"https://invalid.example/?tenant=local&page=alerts", "/?page=alerts", "/?tenant=local&page=unknown", "/?tenant=local&page=alerts&page=events", "/?tenant=local&page=alerts&id=123"} {
		if got := evidenceReturn(raw); got != "/" {
			t.Errorf("unexpected destination %q for %q", got, raw)
		}
	}
}
