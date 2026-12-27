package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

type routeInventory []string

func (r *routeInventory) Handle(pattern string, _ http.Handler) { *r = append(*r, pattern) }
func (r *routeInventory) HandleFunc(pattern string, _ func(http.ResponseWriter, *http.Request)) {
	*r = append(*r, pattern)
}

// Exercise the actual router, including its middleware, for every registered API method.
// Anonymous requests must be rejected before the handler tries to use a database.
func TestConsoleRouteAccess(t *testing.T) {
	var routes routeInventory
	s := server{proxySecret: "test-only"}
	s.registerRoutes(&routes, http.NotFoundHandler())
	app := s.routes(http.NotFoundHandler())
	params := regexp.MustCompile(`\{[^}]+\}`)
	count := 0
	for _, pattern := range routes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok || !(strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/scim/")) {
			continue
		}
		count++
		t.Run(pattern, func(t *testing.T) {
			req := httptest.NewRequest(method, params.ReplaceAllString(path, "fixture"), nil)
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, req)
			if req.Pattern != pattern || rec.Code != http.StatusUnauthorized {
				t.Errorf("matched %q, returned %d, want %q and 401", req.Pattern, rec.Code, pattern)
			}
		})
	}
	if count == 0 {
		t.Fatal("no API routes registered")
	}
	t.Logf("checked %d API method and path combinations", count)
	for path, want := range map[string]int{"/healthz": 200, "/api/unknown": 404, "/unknown": 404} {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s returned %d, want %d", path, rec.Code, want)
		}
	}
}
