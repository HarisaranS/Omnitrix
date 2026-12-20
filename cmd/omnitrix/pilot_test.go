package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	collectorprotocol "github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/entra"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
)

func TestPilotIdentityFlow(t *testing.T) {
	dsn, err := secretSetting("OMNITRIX_TEST_DATABASE")
	if err != nil {
		t.Fatal(err)
	}
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for the pilot integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	const token = "integration-entra-collector-fixture-only"
	const cloudToken = "integration-cloud-collector-fixture-only"
	const cloudActor = "arn:aws:iam::123456789012:user/pilot"
	tenant := "pilot-" + time.Now().UTC().Format("20060102T150405.000000000")

	cfg := configuration{
		Tenants: []string{tenant}, setupAdmins: map[string]map[string]bool{tenant: {"bootstrap": true}},
		Entities: []entityConfig{{Tenant: tenant, ID: "pilot-entity", Aliases: []entityAlias{
			{Source: "entra", Actor: "fixture-user"}, {Source: "cloudtrail", Actor: cloudActor},
		}}},
		byDigest: map[[sha256.Size]byte]collector{
			sha256.Sum256([]byte(token)):      {Tenant: tenant, Source: "entra"},
			sha256.Sum256([]byte(cloudToken)): {Tenant: tenant, Source: "cloudtrail"},
		},
	}
	if err := cfg.indexEntities(map[string]map[string]int{tenant: {"entra": 60, "cloudtrail": 60}}); err != nil {
		t.Fatal(err)
	}
	s := server{db: store{pool}, config: cfg, proxySecret: "unused-header-in-native-mode"}
	if err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO omnitrix.setup_members(tenant,subject,role) VALUES($1,'pilot-subject','analyst')", tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.routes(http.NotFoundHandler()).ServeHTTP(w, r)
	}))
	app.StartTLS()
	defer func() { app.Close() }()
	publicURL := app.URL

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, new(jose.SignerOptions).WithHeader("kid", "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := ""
	type grant struct{ nonce, challenge string }
	var grantMu sync.Mutex
	grants := map[string]grant{}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			reply(w, 200, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}})
		case "/keys":
			reply(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fixture", Algorithm: string(jose.RS256)}}})
		case "/authorize":
			q := r.URL.Query()
			if q.Get("redirect_uri") != publicURL+"/auth/callback" || q.Get("code_challenge_method") != "S256" ||
				q.Get("nonce") == "" || q.Get("code_challenge") == "" {
				http.Error(w, "invalid authorize request", http.StatusBadRequest)
				return
			}
			code := opaqueToken()
			grantMu.Lock()
			grants[code] = grant{q.Get("nonce"), q.Get("code_challenge")}
			grantMu.Unlock()
			http.Redirect(w, r, publicURL+"/auth/callback?"+url.Values{"state": {q.Get("state")}, "code": {code}}.Encode(), 303)
		case "/token":
			id, secret, ok := r.BasicAuth()
			if err := r.ParseForm(); err != nil || !ok || id != "pilot-client" || secret != "pilot-client-fixture" {
				t.Log("fixture rejected token request authentication")
				http.Error(w, "invalid token exchange", http.StatusUnauthorized)
				return
			}
			code := r.Form.Get("code")
			grantMu.Lock()
			grant, ok := grants[code]
			delete(grants, code)
			grantMu.Unlock()
			if !ok || grant.challenge != oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) {
				t.Log("fixture rejected token request verifier")
				http.Error(w, "invalid PKCE verifier", http.StatusUnauthorized)
				return
			}
			signed, err := jwt.Signed(signer).Claims(jwt.Claims{
				Issuer: issuer, Subject: "pilot-subject", Audience: jwt.Audience{"pilot-client"},
				Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now()),
			}).Claims(map[string]any{"nonce": grant.nonce}).Serialize()
			if err != nil {
				t.Logf("fixture signing error: %v", err)
				http.Error(w, "fixture signing failed", 500)
				return
			}
			reply(w, 200, map[string]string{"token_type": "Bearer", "access_token": "fixture-token", "id_token": signed})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	provider.Client().CheckRedirect = noRedirect
	app.Client().CheckRedirect = noRedirect
	s.identity, err = newIdentityGateway(ctx, provider.Client(), issuer, publicURL, "pilot-client", "pilot-client-fixture", cfg, pool)
	if err != nil {
		t.Fatal(err)
	}

	call := func(client *http.Client, method, endpoint, body string, cookie *http.Cookie, want int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Omnitrix-Subject", "pilot-subject")
		req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Omnitrix-Request", "analyst-console")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != want {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s returned %d, expected %d: %s", method, req.URL.Path, resp.StatusCode, want, body)
		}
		return resp
	}
	call(app.Client(), "GET", app.URL+"/api/v1/session", "", nil, 401)
	target := evidenceHref(tenant, "case", "18467d00-c7d9-4ca0-9a9f-6bfda886870c")
	login := call(app.Client(), "GET", app.URL+"/auth/login?"+url.Values{"return_to": {target}}.Encode(), "", nil, 303)
	state := login.Cookies()[0]
	if !state.Secure || !state.HttpOnly || state.SameSite != http.SameSiteLaxMode {
		t.Fatal("OIDC flow cookie lacks required attributes")
	}
	auth := call(provider.Client(), "GET", login.Header.Get("Location"), "", nil, 303)
	callbackURL := auth.Header.Get("Location")
	call(app.Client(), "GET", callbackURL, "", nil, 401)
	// Shut down the login replica and finish the same OIDC flow on a replacement.
	app.Close()
	s.identity, err = newIdentityGateway(ctx, provider.Client(), issuer, publicURL, "pilot-client", "pilot-client-fixture", cfg, pool)
	if err != nil {
		t.Fatal(err)
	}
	app = httptest.NewTLSServer(s.routes(http.NotFoundHandler()))
	app.Client().CheckRedirect = noRedirect
	callbackURL = app.URL + strings.TrimPrefix(callbackURL, publicURL)

	callback := call(app.Client(), "GET", callbackURL, "", state, 303)
	if callback.Header.Get("Location") != target {
		t.Fatal("evidence link was lost during sign-in")
	}
	call(app.Client(), "GET", callbackURL, "", state, 401)
	var session *http.Cookie
	for _, cookie := range callback.Cookies() {
		if cookie.Name == sessionCookie && cookie.Value != "" {
			session = cookie
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly {
		t.Fatal("missing protected session")
	}
	// Retire the callback replica. Its authenticated cookie must work on the next API replica.
	app.Close()
	s.identity, err = newIdentityGateway(ctx, provider.Client(), issuer, publicURL, "pilot-client", "pilot-client-fixture", cfg, pool)
	if err != nil {
		t.Fatal(err)
	}
	app = httptest.NewTLSServer(s.routes(http.NotFoundHandler()))
	app.Client().CheckRedirect = noRedirect

	call(app.Client(), "GET", app.URL+"/api/v1/session", "", session, 200)

	if barrier := os.Getenv("OMNITRIX_TEST_PROMOTION_BARRIER"); barrier != "" {
		ready := filepath.Join(barrier, "ready")
		promoted := filepath.Join(barrier, "promoted")
		if err := os.WriteFile(ready, []byte("OIDC session committed\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := os.Stat(promoted); err == nil {
				break
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for PostgreSQL promotion")
			case <-time.After(100 * time.Millisecond):
			}
		}
		// The first checkout can encounter a socket to the former primary. Wait
		// for the same application pool to reconnect through its multi-host DSN.
		for {
			var writable bool
			if err := pool.QueryRow(ctx, `SELECT NOT pg_is_in_recovery()`).Scan(&writable); err == nil && writable {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("application pool failed to reconnect to the new primary")
			case <-time.After(100 * time.Millisecond):
			}
		}
		call(app.Client(), "GET", app.URL+"/api/v1/session", "", session, 200)
		freshStart := call(app.Client(), "GET", app.URL+"/auth/login", "", nil, 303)
		freshAuth := call(provider.Client(), "GET", freshStart.Header.Get("Location"), "", nil, 303)
		freshCallback := app.URL + strings.TrimPrefix(freshAuth.Header.Get("Location"), publicURL)
		fresh := call(app.Client(), "GET", freshCallback, "", freshStart.Cookies()[0], 303)
		var freshSession *http.Cookie
		for _, cookie := range fresh.Cookies() {
			if cookie.Name == sessionCookie && cookie.Value != "" {
				freshSession = cookie
			}
		}
		if freshSession == nil {
			t.Fatal("fresh OIDC session missing after promotion")
		}
		call(app.Client(), "GET", app.URL+"/api/v1/session", "", freshSession, 200)
		t.Log("Existing OIDC session survived database promotion and a fresh signed sign-in succeeded.")
	}

	now := time.Now().UTC()
	var graphServer *httptest.Server
	var graphDenied atomic.Bool
	graphDenied.Store(true)
	graphServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if graphDenied.Load() {
			http.Error(w, "provider error detail", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1.0/auditLogs/signIns" || !strings.Contains(r.URL.Query().Get("$filter"), "createdDateTime") {
			http.Error(w, "bad Graph query", 400)
			return
		}
		graphEvent := func(id string, code int) map[string]any {
			return map[string]any{"id": id, "createdDateTime": now.Add(-10 * time.Minute), "userId": "fixture-user",
				"status": map[string]int{"errorCode": code}, "userPrincipalName": "excluded@example.invalid"}
		}
		if r.URL.Query().Get("$skiptoken") == "next" {
			reply(w, 200, map[string]any{"value": []any{graphEvent("graph-success", 0)}})
			return
		}
		next := *r.URL
		q := next.Query()
		q.Set("$skiptoken", "next")
		next.RawQuery = q.Encode()
		reply(w, 200, map[string]any{"value": []any{graphEvent("graph-failure", 50126)}, "@odata.nextLink": graphServer.URL + next.String()})
	}))
	defer graphServer.Close()
	endpoint, _ := url.Parse(graphServer.URL + "/v1.0/auditLogs/signIns")
	connector := entra.Connector{Graph: graphServer.Client(), Intake: app.Client(), Endpoint: endpoint,
		IntakeURL: app.URL + "/api/v1/ingest/events", IntakeToken: token}
	checkpoint := filepath.Join(t.TempDir(), "checkpoint")
	if err := entra.CollectWindow(ctx, connector, checkpoint, now); err == nil || err.Error() != "entra_access" {
		t.Fatalf("expected Entra permission denial, got %v", err)
	}
	if _, err := os.Stat(checkpoint); !os.IsNotExist(err) {
		t.Fatalf("permission denial must not advance the checkpoint: %v", err)
	}
	assertPoll := func(expectedState, expectedCode string) {
		t.Helper()
		err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			var state, code string
			if err := tx.QueryRow(ctx, `SELECT state, coalesce(error_code,'') FROM omnitrix.collector_health
				WHERE tenant=$1 AND source='entra'`, tenant).Scan(&state, &code); err != nil {
				return err
			}
			if state != expectedState || code != expectedCode {
				return fmt.Errorf("unexpected poll status: %q %q", state, code)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	assertPoll("error", "entra_access")
	graphDenied.Store(false)
	for range 2 {
		if err := entra.CollectWindow(ctx, connector, checkpoint, now); err != nil {
			t.Fatal(err)
		}
	}
	assertPoll("healthy", "")
	if err := collectorprotocol.Send(ctx, app.Client(), connector.IntakeURL, cloudToken, []collectorprotocol.Record[map[string]string]{{
		ID: "aws-api-event", Normalized: map[string]any{"schema_version": "1.3.0", "time": now.Add(-9 * time.Minute).UnixMilli(),
			"class_uid": 6003, "activity_id": 0, "status_id": 1, "actor": cloudActor, "message": "iam.amazonaws.com ListRoles"},
		Raw: map[string]string{"eventName": "ListRoles"},
	}}); err != nil {
		t.Fatal(err)
	}
	if processed, err := s.db.process(ctx, tenant, rules); err != nil || processed != 3 {
		t.Fatalf("detection worker processed %d records: %v", processed, err)
	}
	path := app.URL + "/api/v1/tenants/" + tenant
	var alerts page[alertRow]
	list := call(app.Client(), "GET", path+"/alerts", "", session, 200)
	if err := json.NewDecoder(list.Body).Decode(&alerts); err != nil || len(alerts.Items) != 1 {
		t.Fatalf("expected one failed-sign-in alert: %+v, %v", alerts, err)
	}
	alertPath := path + "/alerts/" + alerts.Items[0].ID
	evidence := call(app.Client(), "GET", alertPath, "", session, 200)
	var detail alertDetail
	if err := json.NewDecoder(evidence.Body).Decode(&detail); err != nil || detail.SourceID != "graph-failure" ||
		!strings.Contains(detail.Raw, "50126") || strings.Contains(detail.Raw, "excluded@example.invalid") {
		t.Fatalf("unexpected Entra evidence: %+v, %v", detail, err)
	}
	var timeline investigation
	investigated := call(app.Client(), "GET", alertPath+"/investigation", "", session, 200)
	if err := json.NewDecoder(investigated.Body).Decode(&timeline); err != nil || timeline.EntityID != "pilot-entity" ||
		timeline.Seed.SourceID != "graph-failure" || len(timeline.Related) != 2 ||
		timeline.Related[0].SourceID != "aws-api-event" || timeline.Related[1].SourceID != "graph-success" {
		t.Fatalf("unexpected cross-provider timeline: %+v, %v", timeline, err)
	}
	opened := call(app.Client(), "POST", alertPath+"/case", "{}", session, 201)
	var c caseRow
	if err := json.NewDecoder(opened.Body).Decode(&c); err != nil {
		t.Fatal(err)
	}
	call(app.Client(), "PATCH", path+"/cases/"+c.ID, `{"status":"benign","note":"Reviewed Entra fixture","revision":1}`, session, 200)
	call(app.Client(), "POST", app.URL+"/auth/logout", "", session, 200)
	call(app.Client(), "GET", path+"/alerts", "", session, 401)
}
