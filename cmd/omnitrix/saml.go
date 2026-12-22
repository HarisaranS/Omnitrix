package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const samlSessionCookie = "__Host-omnitrix-saml-session"
const samlFlowCookie = "__Host-omnitrix-saml-flow"

type samlWorkspace struct {
	Tenant       string `json:"tenant"`
	EntityID     string `json:"idp_entity_id"`
	MetadataFile string `json:"idp_metadata_file"`
}

type workspaceSAML struct {
	sp    *saml.ServiceProvider
	store identityStore
	scim  scimWorkspace
}

func (cfg configuration) validateSAML() error {
	seen := make(map[string]bool)
	for _, entry := range cfg.SAML {
		if cfg.scimWorkspaces[entry.Tenant].Tenant == "" || entry.EntityID == "" ||
			len(entry.EntityID) > 2048 || entry.MetadataFile == "" || seen[entry.Tenant] {
			return errors.New("each SAML workspace requires SCIM, a unique workspace binding, and pinned IdP metadata and entity ID")
		}
		seen[entry.Tenant] = true
	}
	return nil
}

func loadWorkspaceSAML(cfg configuration, origin string, pool *pgxpool.Pool) (map[string]*workspaceSAML, error) {
	if len(cfg.SAML) == 0 {
		return nil, nil
	}
	base, err := httpsURL(origin)
	if err != nil || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("SAML requires OMNITRIX_PUBLIC_ORIGIN to be an HTTPS origin")
	}
	gateways := make(map[string]*workspaceSAML, len(cfg.SAML))
	for _, entry := range cfg.SAML {
		file, err := os.Open(entry.MetadataFile)
		if err != nil {
			return nil, errors.New("could not open pinned SAML IdP metadata")
		}
		const limit = 1 << 20
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		file.Close()
		if err != nil || len(data) > limit {
			return nil, errors.New("invalid or oversized SAML IdP metadata")
		}
		metadata, err := samlsp.ParseMetadataByEntityID(data, entry.EntityID)
		if err != nil || metadata == nil || metadata.EntityID != entry.EntityID {
			return nil, errors.New("SAML metadata does not identify the configured IdP")
		}
		if !metadata.ValidUntil.IsZero() && !time.Now().Before(metadata.ValidUntil) {
			return nil, errors.New("the pinned SAML IdP metadata has expired")
		}
		acs, meta := *base, *base
		prefix := "/auth/saml/" + entry.Tenant
		acs.Path, meta.Path = prefix+"/acs", prefix+"/metadata"
		sp := &saml.ServiceProvider{EntityID: meta.String(), MetadataURL: meta, AcsURL: acs, IDPMetadata: metadata, AuthnNameIDFormat: saml.PersistentNameIDFormat}
		if _, err := httpsURL(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)); err != nil {
			return nil, errors.New("SAML IdP must provide an HTTPS redirect SSO endpoint")
		}
		scope := sha256.Sum256([]byte("saml\x00" + entry.Tenant + "\x00" + entry.EntityID + "\x00" + meta.String()))
		gateways[entry.Tenant] = &workspaceSAML{sp: sp, store: identityStore{pool: pool, scope: hex.EncodeToString(scope[:])}, scim: cfg.scimWorkspaces[entry.Tenant]}
	}
	return gateways, nil
}

func setSAMLFlowCookie(w http.ResponseWriter, value string, expiry time.Time) {
	cookie := &http.Cookie{Name: samlFlowCookie, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteNoneMode, Expires: expiry}
	if value == "" {
		cookie.MaxAge = -1
	}
	http.SetCookie(w, cookie)
}

func (s server) samlLogin(w http.ResponseWriter, r *http.Request) {
	tenant := r.URL.Query().Get("workspace")
	g := s.saml[tenant]
	if g == nil {
		samlSignInFailure(w, r, 404, "workspace", "SAML sign-in is unavailable for this workspace.", r.URL.Query().Get("return_to"))
		return
	}
	request, err := g.sp.MakeAuthenticationRequest(g.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		problem(w, 503, "Could not initiate SAML sign-in.")
		return
	}
	state := opaqueToken()
	destination, err := request.Redirect(state, g.sp)
	if err != nil {
		problem(w, 503, "Could not initiate SAML sign-in.")
		return
	}
	flow := loginFlow{returnTo: evidenceReturn(r.URL.Query().Get("return_to")), nonce: request.ID, expires: time.Now().Add(5 * time.Minute)}
	if err := g.store.createFlow(r.Context(), state, flow); err != nil {
		identityError(w, err)
		return
	}
	setSAMLFlowCookie(w, state, flow.expires)
	http.Redirect(w, r, destination.String(), http.StatusSeeOther)
}

func (s server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	g := s.saml[r.PathValue("workspace")]
	if g == nil {
		http.NotFound(w, r)
		return
	}
	data, err := xml.Marshal(g.sp.Metadata())
	if err != nil {
		problem(w, 503, "SAML metadata unavailable.")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(data)
}

func (s server) samlACS(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("workspace")
	g := s.saml[tenant]
	if g == nil {
		http.NotFound(w, r)
		return
	}
	returnTo := "/"
	reject := func() {
		samlSignInFailure(w, r, 401, "response", "Invalid or expired SAML sign-in response.", returnTo)
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		reject()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	if err := r.ParseForm(); err != nil {
		reject()
		return
	}
	cookie, err := r.Cookie(samlFlowCookie)
	state, response := r.PostForm["RelayState"], r.PostForm["SAMLResponse"]
	if err != nil || len(state) != 1 || len(state[0]) != 43 || len(response) != 1 ||
		subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state[0])) != 1 {
		reject()
		return
	}
	setSAMLFlowCookie(w, "", time.Unix(0, 0))
	flow, err := g.store.consumeFlow(r.Context(), state[0])
	if errors.Is(err, pgx.ErrNoRows) {
		reject()
		return
	}
	if err != nil {
		identityError(w, err)
		return
	}
	returnTo = flow.returnTo
	data, err := base64.StdEncoding.DecodeString(response[0])
	if err != nil {
		reject()
		return
	}
	assertion, err := g.sp.ParseXMLResponse(data, []string{flow.nonce}, g.sp.AcsURL)
	if err != nil || assertion == nil || assertion.Subject == nil || assertion.Subject.NameID == nil ||
		assertion.Subject.NameID.Format != string(saml.PersistentNameIDFormat) || !validSubject(assertion.Subject.NameID.Value) || len(assertion.AuthnStatements) == 0 {
		reject()
		return
	}
	subject := assertion.Subject.NameID.Value
	p, err := s.samlAccess(r.Context(), subject, tenant)
	if err != nil {
		dbError(w, err)
		return
	}
	if p.Role == "" {
		samlSignInFailure(w, r, 403, "membership", "An active SCIM membership is required in this workspace.", returnTo)
		return
	}
	expires := time.Now().Add(time.Hour)
	for _, statement := range assertion.AuthnStatements {
		if statement.SessionNotOnOrAfter != nil && statement.SessionNotOnOrAfter.Before(expires) {
			expires = *statement.SessionNotOnOrAfter
		}
	}
	if !expires.After(time.Now()) {
		reject()
		return
	}
	previous := ""
	if oldTenant, oldToken := s.samlSession(r); oldTenant == tenant {
		previous = oldToken
	}
	token := opaqueToken()
	if err := g.store.createSession(r.Context(), token, subject, previous, expires); err != nil {
		identityError(w, err)
		return
	}
	setIdentityCookie(w, samlSessionCookie, tenant+"|"+token, expires)
	setIdentityCookie(w, sessionCookie, "", time.Unix(0, 0))
	http.Redirect(w, r, flow.returnTo, http.StatusSeeOther)
}

func samlSignInFailure(w http.ResponseWriter, r *http.Request, status int, code, detail, returnTo string) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		destination, _ := url.Parse(evidenceReturn(returnTo))
		query := destination.Query()
		query.Set("saml_error", code)
		destination.RawQuery = query.Encode()
		http.Redirect(w, r, destination.String(), http.StatusSeeOther)
		return
	}
	problem(w, status, detail)
}

func (s server) samlSession(r *http.Request) (string, string) {
	cookie, err := r.Cookie(samlSessionCookie)
	if err != nil {
		return "", ""
	}
	tenant, token, ok := strings.Cut(cookie.Value, "|")
	if !ok || len(token) != 43 || s.saml[tenant] == nil {
		return "", ""
	}
	return tenant, token
}

func (s server) samlAccess(ctx context.Context, subject, tenant string) (session, error) {
	p := session{Subject: subject, Tenant: tenant, NativeSAML: true}
	g := s.saml[tenant]
	if g == nil {
		return p, nil
	}
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		role, _, err := readManagedSCIMRole(ctx, tx, tenant, subject, g.scim)
		if err == nil && role != "" {
			p.Role = role
			p.Scopes = directRoleScopes(role)
		}
		return err
	})
	return p, err
}

func (s server) signOut(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Omnitrix-Request") != "analyst-console" {
		problem(w, 403, "Missing analyst request header.")
		return
	}
	if tenant, token := s.samlSession(r); tenant != "" {
		if err := s.saml[tenant].store.revoke(r.Context(), token); err != nil {
			identityError(w, err)
			return
		}
	}
	setIdentityCookie(w, samlSessionCookie, "", time.Unix(0, 0))
	if s.identity != nil {
		s.identity.logout(w, r)
		return
	}
	reply(w, 200, map[string]string{"status": "signed out"})
}
