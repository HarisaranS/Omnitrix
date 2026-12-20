package oktalog

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestNextLinkScope(t *testing.T) {
	origin, _ := url.Parse("https://tenant.okta.com")
	next, err := nextLink([]string{`<https://tenant.okta.com/api/v1/logs?limit=100>; rel="self", <https://tenant.okta.com/api/v1/logs?after=one>; rel="next"`}, origin)
	if err != nil || next.Query().Get("after") != "one" {
		t.Fatalf("expected Okta next link: %v %v", next, err)
	}
	for _, target := range []string{"https://other.okta.com/api/v1/logs?after=one", "https://tenant.okta.com/api/v1/users?after=one", "http://tenant.okta.com/api/v1/logs?after=one"} {
		if _, err := nextLink([]string{"<" + target + `>; rel="next"`}, origin); err == nil {
			t.Errorf("accepted out-of-scope link %q", target)
		}
	}
}
func TestRateLimit(t *testing.T) {
	headers := http.Header{"Retry-After": {"30"}, "X-Rate-Limit-Reset": {"0"}}
	f := apiFailure(429, headers)
	if f.Code != "okta_throttled" || !f.Retry || f.Delay != 30*time.Second {
		t.Fatalf("unexpected rate-limit handling: %+v", f)
	}
}
