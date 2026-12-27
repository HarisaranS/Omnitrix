package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSCIMWorkspaceLifecycle(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for the SCIM integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	suffix := fmt.Sprint(time.Now().UnixNano())
	a, b := "scim-a-"+suffix, "scim-b-"+suffix
	tokenA := "scim-a-fixture-token-with-enough-entropy-" + suffix
	tokenB := "scim-b-fixture-token-with-enough-entropy-" + suffix
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{
		"tenants":[%q,%q],
		"memberships":[{"tenant":%q,"subject":"bootstrap","role":"analyst","tenant_admin":true}],
		"scim":[
		  {"tenant":%q,"token_sha256":"%x","default_role":"viewer","role_mapping":{"Responder":"analyst","ReadOnly":"viewer"}},
		  {"tenant":%q,"token_sha256":"%x","role_mapping":{"Responder":"viewer"}}
		]
	}`, a, b, a, a, sha256.Sum256([]byte(tokenA)), b, sha256.Sum256([]byte(tokenB)))))
	if err != nil {
		t.Fatal(err)
	}
	s := server{config: cfg, db: store{pool}, proxySecret: "scim-proxy-test-secret-fixture"}
	handler := s.routes(http.NotFoundHandler())
	call := func(method, path, bearer, subject string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		var content []byte
		if body != nil {
			var err error
			content, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(content)).WithContext(ctx)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", scimMedia)
		}
		if subject != "" {
			req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
			req.Header.Set("X-Omnitrix-Subject", subject)
			req.Header.Set("X-Omnitrix-Request", "analyst-console")
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.Code, status, res.Body)
		}
		return res
	}
	provider := "/scim/v2/" + a + "/ServiceProviderConfig"
	call("GET", provider, tokenB, "", nil, http.StatusUnauthorized)
	config := call("GET", provider, tokenA, "", nil, http.StatusOK)
	var capabilities struct {
		Patch  struct{ Supported bool }
		Filter struct{ Supported bool }
	}
	if err := json.Unmarshal(config.Body.Bytes(), &capabilities); err != nil || !capabilities.Patch.Supported || !capabilities.Filter.Supported {
		t.Fatalf("invalid SCIM provider capabilities: %s", config.Body)
	}
	usersA, usersB := "/scim/v2/"+a+"/Users", "/scim/v2/"+b+"/Users"
	apiA, apiB := "/api/v1/tenants/"+a, "/api/v1/tenants/"+b
	const subject = "immutable-oidc-subject"
	identity := identityStore{pool: pool, scope: "scim-session-" + suffix}
	sessionToken := "scim-test-existing-sign-in-" + suffix
	if err := identity.createSession(ctx, sessionToken, subject, "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	native := s
	native.identity = &identityGateway{db: identity}
	nativeHandler := native.routes(http.NotFoundHandler())
	checkExistingSignIn := func(path string, status int) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionToken})
		res := httptest.NewRecorder()
		nativeHandler.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("existing sign-in %s: got %d, want %d: %s", path, res.Code, status, res.Body)
		}
	}

	create := func(external, name, role string, active bool) map[string]any {
		return map[string]any{"schemas": []string{scimCore}, "externalId": external, "userName": name, "active": active,
			"roles": []scimRoleValue{{Value: role}}}
	}
	patch := func(ops ...map[string]any) map[string]any {
		return map[string]any{"schemas": []string{scimMessages + "PatchOp"}, "Operations": ops}
	}
	update := func(path string, value any) map[string]any {
		return map[string]any{"op": "replace", "path": path, "value": value}
	}
	created := call("POST", usersA, tokenA, "", create(subject, "Analyst@fixture.invalid", "Responder", false), 201)
	if created.Header().Get("Content-Type") != scimMedia {
		t.Fatal("unexpected SCIM response format")
	}
	path := created.Header().Get("Location")
	if path == "" {
		t.Fatal("SCIM create must return a location")
	}
	call("POST", usersA, tokenA, "", create("someone-else", "analyst@fixture.invalid", "Responder", true), 409)
	call("POST", usersA, tokenA, "", create("bootstrap", "bootstrap@fixture.invalid", "Responder", true), 409)
	call("PUT", apiA+"/setup/team", "", "bootstrap", map[string]string{"subject": subject, "role": "analyst"}, 409)
	call("POST", usersB, tokenA, "", create(subject, "analyst@fixture.invalid", "Responder", true), 401)
	call("GET", apiA+"/dashboard", "", subject, nil, 403)
	other := call("POST", usersB, tokenB, "", create(subject, "analyst@fixture.invalid", "Responder", true), 201)
	call("GET", usersB+path[len(usersA):], tokenB, "", nil, 404)

	call("PATCH", path, tokenA, "", patch(update("active", true)), 200)
	call("GET", apiA+"/dashboard", "", subject, nil, 200)
	checkExistingSignIn(apiA+"/dashboard", 200)
	call("GET", apiB+"/dashboard", "", subject, nil, 403)
	call("GET", apiB+"/events", "", subject, nil, 200)
	call("GET", usersA+"?filter=userName%20eq%20%22analyst%40fixture.invalid%22", tokenA, "", nil, 200)
	var listing struct {
		Total int `json:"totalResults"`
	}
	filtered := call("GET", usersA+"?filter=externalId%20eq%20%22"+subject+"%22", tokenA, "", nil, 200)
	if err := json.Unmarshal(filtered.Body.Bytes(), &listing); err != nil || listing.Total != 1 {
		t.Fatalf("unexpected SCIM filter result: %s", filtered.Body)
	}

	call("PATCH", path, tokenA, "", patch(update("active", false), update("roles", []scimRoleValue{{Value: "administrator"}})), 400)
	call("GET", apiA+"/dashboard", "", subject, nil, 200)
	call("PATCH", path, tokenA, "", patch(update("roles", []scimRoleValue{{Value: "ReadOnly"}})), 200)
	call("GET", apiA+"/dashboard", "", subject, nil, 403)
	checkExistingSignIn(apiA+"/dashboard", 403)
	checkExistingSignIn(apiA+"/events", 200)
	call("GET", apiA+"/events", "", subject, nil, 200)
	call("PATCH", path, tokenA, "", patch(update("externalId", "different-subject")), 400)
	call("PATCH", path, tokenA, "", patch(map[string]any{"op": "replace", "value": map[string]any{"active": false}}), 200)
	call("GET", apiA+"/events", "", subject, nil, 403)
	call("GET", apiB+"/events", "", subject, nil, 200)

	call("PUT", path, tokenA, "", create(subject, "renamed@fixture.invalid", "Responder", true), 200)
	call("GET", apiA+"/dashboard", "", subject, nil, 200)
	call("DELETE", path, tokenA, "", nil, 204)
	call("GET", path, tokenA, "", nil, 404)
	checkExistingSignIn(apiA+"/events", 403)
	checkExistingSignIn(apiB+"/events", 200)
	call("GET", apiA+"/events", "", subject, nil, 403)
	call("GET", other.Header().Get("Location"), tokenB, "", nil, 200)
	call("GET", apiB+"/events", "", subject, nil, 200)
}
