package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSAMLWorkspaceSCIM(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for the SAML/SCIM integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	idp, metadata := localSAMLProvider(t)
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenant, other := "saml-a-"+suffix, "saml-b-"+suffix
	bearer, otherBearer := "saml-"+opaqueToken(), "saml-"+opaqueToken()
	entry := func(tenant, token string) string {
		return fmt.Sprintf(`{"tenant":%q,"token_sha256":"%x","role_mapping":{"Responder":"analyst","ReadOnly":"viewer"}}`, tenant, sha256.Sum256([]byte(token)))
	}
	samlEntry := func(tenant string) string {
		return fmt.Sprintf(`{"tenant":%q,"idp_entity_id":%q,"idp_metadata_file":%q}`, tenant, idp.MetadataURL.String(), metadata)
	}
	cfg, err := parseConfig([]byte(fmt.Sprintf(`{"tenants":[%q,%q],"scim":[%s,%s],"saml":[%s,%s]}`,
		tenant, other, entry(tenant, bearer), entry(other, otherBearer), samlEntry(tenant), samlEntry(other))))
	if err != nil {
		t.Fatal(err)
	}
	gateways, err := loadWorkspaceSAML(cfg, "https://soc.example.test", pool)
	if err != nil {
		t.Fatal(err)
	}
	s := server{config: cfg, db: store{pool}, saml: gateways}
	handler := s.routes(http.NotFoundHandler())
	request := func(method, path string, body io.Reader) *http.Request {
		return httptest.NewRequest(method, path, body).WithContext(ctx)
	}
	call := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, r)
		if res.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", r.Method, r.URL.Path, res.Code, status, res.Body)
		}
		return res
	}
	cookie := func(res *httptest.ResponseRecorder, name string) *http.Cookie {
		t.Helper()
		for _, cookie := range res.Result().Cookies() {
			if cookie.Name == name {
				return cookie
			}
		}
		t.Fatalf("missing cookie %s", name)
		return nil
	}

	const subject = "immutable-saml-subject"
	sp := gateways[tenant].sp
	var spMetadata saml.EntityDescriptor
	metadataResponse := call(request("GET", sp.MetadataURL.String(), nil), 200)
	if err := xml.Unmarshal(metadataResponse.Body.Bytes(), &spMetadata); err != nil {
		t.Fatal(err)
	}
	if spMetadata.EntityID != sp.MetadataURL.String() || len(spMetadata.SPSSODescriptors) != 1 {
		t.Fatal("unexpected service provider metadata")
	}
	signIn := func(status int) *httptest.ResponseRecorder {
		t.Helper()
		login := call(request("GET", "/auth/saml/login?workspace="+tenant, nil), 303)
		destination, err := url.Parse(login.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		flowCookie := cookie(login, samlFlowCookie)
		if !flowCookie.Secure || !flowCookie.HttpOnly || flowCookie.SameSite != http.SameSiteNoneMode {
			t.Fatal("invalid SAML flow cookie settings")
		}
		form := signedSAMLForm(t, idp, &spMetadata, destination, subject)
		formData := url.Values{"RelayState": {form.RelayState}, "SAMLResponse": {form.SAMLResponse}}.Encode()
		acs := request("POST", form.URL, strings.NewReader(formData))
		acs.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		acs.AddCookie(flowCookie)
		return call(acs, status)
	}
	scim := func(method, path, bearer string, value any, status int) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		r := request(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("Content-Type", scimMedia)
		return call(r, status)
	}

	signIn(403)
	user := map[string]any{"schemas": []string{scimCore}, "externalId": subject, "userName": "operator@example.test",
		"active": true, "roles": []scimRoleValue{{Value: "Responder"}}}
	created := scim("POST", "/scim/v2/"+tenant+"/Users", bearer, user, 201).Header().Get("Location")
	scim("POST", "/scim/v2/"+other+"/Users", otherBearer, user, 201)
	session := cookie(signIn(303), samlSessionCookie)
	check := func(path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := request("GET", path, nil)
		r.AddCookie(session)
		return call(r, status)
	}
	var memberships []struct {
		Tenant     string `json:"tenant"`
		Role       string `json:"role"`
		NativeSAML bool   `json:"native_saml"`
	}
	if err := json.Unmarshal(check("/api/v1/session", 200).Body.Bytes(), &memberships); err != nil ||
		len(memberships) != 1 || memberships[0].Tenant != tenant || memberships[0].Role != "analyst" || !memberships[0].NativeSAML {
		t.Fatalf("unexpected SAML memberships: %+v, %v", memberships, err)
	}
	api := "/api/v1/tenants/" + tenant
	check(api+"/dashboard", 200)
	check("/api/v1/tenants/"+other+"/events", 403)
	patch := func(path string, value any) {
		t.Helper()
		body := map[string]any{"schemas": []string{scimMessages + "PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": path, "value": value}}}
		scim("PATCH", created, bearer, body, 200)
	}
	patch("roles", []scimRoleValue{{Value: "ReadOnly"}})
	check(api+"/dashboard", 403)
	check(api+"/events", 200)
	patch("active", false)
	check(api+"/events", 403)
	check("/api/v1/session", 403)
	signIn(403)
	logout := request("POST", "/auth/logout", nil)
	logout.AddCookie(session)
	logout.Header.Set("X-Omnitrix-Request", "analyst-console")
	call(logout, 200)
	check("/api/v1/session", 401)
}

func localSAMLProvider(t *testing.T) (*saml.IdentityProvider, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	idp := &saml.IdentityProvider{Key: key, Certificate: cert,
		MetadataURL: url.URL{Scheme: "https", Host: "idp.example.test", Path: "/metadata"},
		SSOURL:      url.URL{Scheme: "https", Host: "idp.example.test", Path: "/sso"}}
	metadata, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "idp.xml")
	if err := os.WriteFile(path, metadata, 0600); err != nil {
		t.Fatal(err)
	}
	return idp, path
}

func signedSAMLForm(t *testing.T, idp *saml.IdentityProvider, metadata *saml.EntityDescriptor, destination *url.URL, subject string) saml.IdpAuthnRequestForm {
	t.Helper()
	compressed, err := base64.StdEncoding.DecodeString(destination.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer reader.Close()
	var authn saml.AuthnRequest
	if err := xml.NewDecoder(reader).Decode(&authn); err != nil {
		t.Fatal(err)
	}
	sp := &metadata.SPSSODescriptors[0]
	now := time.Now()
	req := saml.IdpAuthnRequest{Now: now, IDP: idp, HTTPRequest: httptest.NewRequest("GET", destination.String(), nil), Request: authn, ServiceProviderMetadata: metadata,
		SPSSODescriptor: sp, ACSEndpoint: &sp.AssertionConsumerServices[0], RelayState: destination.Query().Get("RelayState")}
	user := &saml.Session{ID: opaqueToken(), NameID: subject, NameIDFormat: string(saml.PersistentNameIDFormat),
		UserName: subject, CreateTime: now, ExpireTime: now.Add(time.Hour)}
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(&req, user); err != nil {
		t.Fatal(err)
	}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	return form
}
