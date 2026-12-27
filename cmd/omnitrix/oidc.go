package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
)

const flowCookie = "__Host-omnitrix-flow"
const sessionCookie = "__Host-omnitrix-session"

type loginFlow struct {
	returnTo        string
	nonce, verifier string
	expires         time.Time
}

type identityGateway struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	allowed  configuration
	db       identityStore
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS URL without credentials, query or fragment")
	}
	return u, nil
}

func newIdentityGateway(ctx context.Context, client *http.Client, issuer, origin, id, secret string, cfg configuration, pool *pgxpool.Pool) (*identityGateway, error) {
	public, err := httpsURL(origin)
	if err != nil || (public.Path != "" && public.Path != "/") || id == "" || secret == "" {
		return nil, errors.New("OIDC requires a public HTTPS origin and client credentials")
	}
	if _, err := httpsURL(issuer); err != nil {
		return nil, errors.New("invalid OIDC issuer")
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, errors.New("OIDC discovery failed")
	}
	endpoint := provider.Endpoint()
	if _, err := httpsURL(endpoint.AuthURL); err != nil {
		return nil, errors.New("invalid OIDC authorization endpoint")
	}
	if _, err := httpsURL(endpoint.TokenURL); err != nil {
		return nil, errors.New("invalid OIDC token endpoint")
	}
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, errors.New("invalid OIDC metadata")
	}
	if _, err := httpsURL(metadata.JWKS); err != nil {
		return nil, errors.New("invalid OIDC key endpoint")
	}
	scope := sha256.Sum256([]byte(issuer + "\x00" + id + "\x00" + strings.TrimSuffix(origin, "/")))
	return &identityGateway{
		oauth: oauth2.Config{
			ClientID: id, ClientSecret: secret, Endpoint: endpoint,
			Scopes: []string{oidc.ScopeOpenID}, RedirectURL: strings.TrimSuffix(origin, "/") + "/auth/callback",
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: id}),
		client:   client, allowed: cfg,
		db: identityStore{pool: pool, scope: hex.EncodeToString(scope[:])},
	}, nil
}

func opaqueToken() string {
	var bytes [32]byte
	// Go 1.25+ crypto/rand.Read fills the entire buffer or terminates on entropy failure.
	rand.Read(bytes[:])
	return base64.RawURLEncoding.EncodeToString(bytes[:])
}

func setIdentityCookie(w http.ResponseWriter, name, token string, expires time.Time) {
	cookie := &http.Cookie{Name: name, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Expires: expires}
	if token == "" {
		cookie.MaxAge = -1
	}
	http.SetCookie(w, cookie)
}

func (g *identityGateway) login(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	state := opaqueToken()
	flow := loginFlow{returnTo: evidenceReturn(r.URL.Query().Get("return_to")), nonce: opaqueToken(),
		verifier: oauth2.GenerateVerifier(), expires: now.Add(5 * time.Minute)}
	if err := g.db.createFlow(r.Context(), state, flow); err != nil {
		identityError(w, err)
		return
	}
	setIdentityCookie(w, flowCookie, state, flow.expires)
	http.Redirect(w, r, g.oauth.AuthCodeURL(state, oidc.Nonce(flow.nonce), oauth2.S256ChallengeOption(flow.verifier)), http.StatusSeeOther)
}

func (g *identityGateway) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(flowCookie)
	if err != nil || cookie.Value != r.URL.Query().Get("state") {
		problem(w, http.StatusUnauthorized, "Invalid sign-in state.")
		return
	}
	flow, err := g.db.consumeFlow(r.Context(), cookie.Value)
	if errors.Is(err, pgx.ErrNoRows) {
		setIdentityCookie(w, flowCookie, "", time.Unix(0, 0))
		problem(w, http.StatusUnauthorized, "The sign-in request expired or was declined.")
		return
	}
	if err != nil {
		identityError(w, err)
		return
	}
	setIdentityCookie(w, flowCookie, "", time.Unix(0, 0))
	if r.URL.Query().Get("code") == "" {
		problem(w, http.StatusUnauthorized, "The sign-in request expired or was declined.")
		return
	}
	ctx := oidc.ClientContext(r.Context(), g.client)
	token, err := g.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(flow.verifier))
	if err != nil {
		problem(w, http.StatusUnauthorized, "Identity provider sign-in failed.")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := g.verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != flow.nonce {
		problem(w, http.StatusUnauthorized, "Invalid identity provider response.")
		return
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil ||
		((len(id.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != g.oauth.ClientID) {
		problem(w, http.StatusUnauthorized, "Invalid authorized party.")
		return
	}
	hasMembership := false
	now := time.Now()
	for _, tenant := range g.allowed.Tenants {
		p, err := (server{config: g.allowed, db: store{pool: g.db.pool}}).workspaceAccess(r.Context(), id.Subject, tenant, now)
		if err != nil {
			dbError(w, err)
			return
		}
		if p.Role != "" {
			hasMembership = true
			break
		}
	}
	if !hasMembership {
		problem(w, http.StatusForbidden, "No tenant membership is assigned.")
		return
	}
	expires := id.Expiry
	if limit := now.Add(time.Hour); expires.After(limit) {
		expires = limit
	}
	sessionID := opaqueToken()
	previous := ""
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		previous = cookie.Value
	}
	if err := g.db.createSession(r.Context(), sessionID, id.Subject, previous, expires); err != nil {
		identityError(w, err)
		return
	}
	setIdentityCookie(w, samlSessionCookie, "", time.Unix(0, 0))
	setIdentityCookie(w, sessionCookie, sessionID, expires)
	http.Redirect(w, r, flow.returnTo, http.StatusSeeOther)
}

func (g *identityGateway) subject(r *http.Request) (string, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", nil
	}
	return g.db.subject(r.Context(), cookie.Value)
}

func identityError(w http.ResponseWriter, err error) {
	if errors.Is(err, errIdentityCapacity) {
		problem(w, http.StatusServiceUnavailable, "The sign-in capacity was reached. Try again shortly.")
		return
	}
	dbError(w, err)
}

func (g *identityGateway) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Omnitrix-Request") != "analyst-console" {
		problem(w, http.StatusForbidden, "Missing analyst request header.")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		if err := g.db.revoke(r.Context(), cookie.Value); err != nil {
			identityError(w, err)
			return
		}
	}
	setIdentityCookie(w, sessionCookie, "", time.Unix(0, 0))
	reply(w, http.StatusOK, map[string]string{"status": "signed out"})
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// Reconstruct an allowed console evidence path rather than using a supplied redirect verbatim.
func evidenceReturn(raw string) string {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" || parsed.Path != "/" {
		return "/"
	}
	values := parsed.Query()
	tenant, kind, id := values.Get("tenant"), values.Get("evidence"), values.Get("id")
	if values.Has("page") {
		if !identifier.MatchString(tenant) || values.Has("evidence") || values.Has("id") || len(values["page"]) != 1 || len(values["tenant"]) != 1 {
			return "/"
		}
		switch page := values.Get("page"); page {
		case "dashboard", "alerts", "notifications", "cases", "events", "assets", "vulnerabilities", "automation", "rules", "setup", "intel", "operations", "compliance":
			return "/?" + url.Values{"tenant": {tenant}, "page": {page}}.Encode()
		}
		return "/"
	}
	if !identifier.MatchString(tenant) || !uuidPattern.MatchString(id) ||
		(kind != "case" && kind != "event" && kind != "audit" && kind != "alert") {
		return "/"
	}
	return evidenceHref(tenant, kind, id)
}
