package main

import (
	"net/http/httptest"
	"testing"
)

func TestLocalPipelineScope(t *testing.T) {
	for _, p := range []session{{Tenant: "other", Role: "analyst"}, {Tenant: "local", Role: "viewer"}, {Tenant: "local", Role: "delegated"}} {
		w := httptest.NewRecorder()
		server{}.livePipeline(w, httptest.NewRequest("GET", "/", nil), p)
		if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("telemetry access outside local analyst scope")
		}
	}
}
