package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const flowCookie = "__Host-omnitrix-flow"
const sessionCookie = "__Host-omnitrix-session"

type loginFlow struct {
	returnTo        string
	nonce, verifier string
	expires         time.Time
}

type loginSession struct {
	subject string
	expires time.Time
}

type identityGateway struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	allowed  configuration
	mu       sync.Mutex
	flows    map[string]loginFlow
	sessions map[string]loginSession
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS URL without credentials, query or fragment")
	}
	return u, nil
}

func newIdentityGateway(ctx context.Context, client *http.Client, issuer, origin, id, secret string, cfg configuration) (*identityGateway, error) {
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
	return &identityGateway{
		oauth: oauth2.Config{
			ClientID: id, ClientSecret: secret, Endpoint: endpoint,
			Scopes: []string{oidc.ScopeOpenID}, RedirectURL: strings.TrimSuffix(origin, "/") + "/auth/callback",
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: id}),
		client:   client, allowed: cfg,
		flows: make(map[string]loginFlow), sessions: make(map[string]loginSession),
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
	g.mu.Lock()
	for id, pending := range g.flows {
		if !now.Before(pending.expires) {
			delete(g.flows, id)
		}
	}
	if len(g.flows) >= 2048 {
		g.mu.Unlock()
		problem(w, http.StatusServiceUnavailable, "Too many sign-in requests. Try again shortly.")
		return
	}
	g.flows[state] = flow
	g.mu.Unlock()
	setIdentityCookie(w, flowCookie, state, flow.expires)
	http.Redirect(w, r, g.oauth.AuthCodeURL(state, oidc.Nonce(flow.nonce), oauth2.S256ChallengeOption(flow.verifier)), http.StatusSeeOther)
}

func (g *identityGateway) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(flowCookie)
	if err != nil || cookie.Value != r.URL.Query().Get("state") {
		problem(w, http.StatusUnauthorized, "Invalid sign-in state.")
		return
	}
	g.mu.Lock()
	flow, exists := g.flows[cookie.Value]
	delete(g.flows, cookie.Value)
	g.mu.Unlock()
	setIdentityCookie(w, flowCookie, "", time.Unix(0, 0))
	if !exists || !time.Now().Before(flow.expires) || r.URL.Query().Get("code") == "" {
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
		if g.allowed.access(id.Subject, tenant, now).Role != "" {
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
	g.mu.Lock()
	for key, session := range g.sessions {
		if !now.Before(session.expires) {
			delete(g.sessions, key)
		}
	}
	if previous, err := r.Cookie(sessionCookie); err == nil {
		delete(g.sessions, previous.Value)
	}
	if len(g.sessions) >= 10000 {
		g.mu.Unlock()
		problem(w, http.StatusServiceUnavailable, "The session limit was reached. Try again shortly.")
		return
	}
	g.sessions[sessionID] = loginSession{id.Subject, expires}
	g.mu.Unlock()
	setIdentityCookie(w, sessionCookie, sessionID, expires)
	http.Redirect(w, r, flow.returnTo, http.StatusSeeOther)
}

func (g *identityGateway) subject(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	session, present := g.sessions[cookie.Value]
	if !present || !time.Now().Before(session.expires) {
		delete(g.sessions, cookie.Value)
		return ""
	}
	return session.subject
}

func (g *identityGateway) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Omnitrix-Request") != "analyst-console" {
		problem(w, http.StatusForbidden, "Missing analyst request header.")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		g.mu.Lock()
		delete(g.sessions, cookie.Value)
		g.mu.Unlock()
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
	if !identifier.MatchString(tenant) || !uuidPattern.MatchString(id) ||
		(kind != "case" && kind != "event" && kind != "audit") {
		return "/"
	}
	return evidenceHref(tenant, kind, id)
}
