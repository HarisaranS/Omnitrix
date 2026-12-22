package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const scimCore = "urn:ietf:params:scim:schemas:core:2.0:User"
const scimMessages = "urn:ietf:params:scim:api:messages:2.0:"
const scimMedia = "application/scim+json"

type scimWorkspace struct {
	Tenant      string            `json:"tenant"`
	TokenSHA256 string            `json:"token_sha256"`
	DefaultRole string            `json:"default_role,omitempty"`
	RoleMapping map[string]string `json:"role_mapping,omitempty"`
	digest      [sha256.Size]byte
}

func (cfg *configuration) indexSCIM(tenants map[string]bool) error {
	cfg.scimWorkspaces = make(map[string]scimWorkspace)
	tokens := make(map[[sha256.Size]byte]bool)
	for _, entry := range cfg.SCIM {
		digest, err := hex.DecodeString(entry.TokenSHA256)
		if err != nil || len(digest) != sha256.Size || !tenants[entry.Tenant] || cfg.scimWorkspaces[entry.Tenant].Tenant != "" {
			return errors.New("invalid or repeated SCIM workspace configuration")
		}
		copy(entry.digest[:], digest)
		if tokens[entry.digest] || (entry.DefaultRole != "" && !scimRole(entry.DefaultRole)) ||
			(entry.DefaultRole == "" && len(entry.RoleMapping) == 0) {
			return errors.New("SCIM requires a unique token and an explicit analyst or viewer mapping")
		}
		for value, role := range entry.RoleMapping {
			if value == "" || len(value) > 128 || !validSubject(value) || !scimRole(role) {
				return errors.New("invalid SCIM role mapping")
			}
		}
		tokens[entry.digest] = true
		cfg.scimWorkspaces[entry.Tenant] = entry
	}
	return nil
}

func scimRole(role string) bool { return role == "analyst" || role == "viewer" }

func (c scimWorkspace) role(value string) string {
	if value == "" {
		return c.DefaultRole
	}
	return c.RoleMapping[value]
}

type scimUser struct {
	ID, Subject, UserName, RoleValue string
	Active                           bool
	Created, Updated                 time.Time
}

type scimRoleValue struct {
	Value string `json:"value"`
}

type scimUserInput struct {
	Schemas    []string         `json:"schemas"`
	UserName   *string          `json:"userName"`
	ExternalID *string          `json:"externalId"`
	Active     *bool            `json:"active"`
	Roles      *[]scimRoleValue `json:"roles"`
}

const scimUserColumns = "id::text,subject,user_name,role_value,active,created_at,updated_at"

func scanSCIMUser(row pgx.Row) (scimUser, error) {
	var user scimUser
	err := row.Scan(&user.ID, &user.Subject, &user.UserName, &user.RoleValue, &user.Active, &user.Created, &user.Updated)
	return user, err
}

func scimLocation(tenant, id string) string {
	return "/scim/v2/" + tenant + "/Users/" + id
}

func (user scimUser) resource(tenant string) map[string]any {
	roles := []scimRoleValue{}
	if user.RoleValue != "" {
		roles = append(roles, scimRoleValue{Value: user.RoleValue})
	}
	return map[string]any{
		"schemas": []string{scimCore}, "id": user.ID, "userName": user.UserName, "externalId": user.Subject,
		"active": user.Active, "roles": roles,
		"meta": map[string]any{"resourceType": "User", "created": user.Created, "lastModified": user.Updated, "location": scimLocation(tenant, user.ID)},
	}
}

func scimReply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", scimMedia)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func scimProblem(w http.ResponseWriter, status int, kind, detail string) {
	body := map[string]any{"schemas": []string{scimMessages + "Error"}, "status": strconv.Itoa(status), "detail": detail}
	if kind != "" {
		body["scimType"] = kind
	}
	scimReply(w, status, body)
}

func scimRead(w http.ResponseWriter, r *http.Request, dst any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (contentType != scimMedia && contentType != "application/json") {
		scimProblem(w, 415, "", "Use application/scim+json.")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(dst); err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			scimProblem(w, 413, "", "SCIM request exceeds 16 KiB.")
			return false
		}
		scimProblem(w, 400, "invalidSyntax", "Invalid SCIM JSON.")
		return false
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		scimProblem(w, 400, "invalidSyntax", "Send one SCIM document.")
		return false
	}
	return true
}

var errSCIMInvalid = errors.New("invalid SCIM user")
var errSCIMImmutable = errors.New("immutable SCIM subject")
var errSCIMConflict = errors.New("SCIM identity conflict")
var errSCIMLimit = errors.New("SCIM workspace user limit reached")

func applySCIMInput(user *scimUser, input scimUserInput) error {
	if input.ExternalID != nil {
		if user.Subject != "" && user.Subject != *input.ExternalID {
			return errSCIMImmutable
		}
		user.Subject = *input.ExternalID
	}
	if input.UserName != nil {
		user.UserName = *input.UserName
	}
	if input.Active != nil {
		user.Active = *input.Active
	}
	if input.Roles != nil {
		user.RoleValue = ""
		if len(*input.Roles) > 1 {
			return errSCIMInvalid
		}
		if len(*input.Roles) == 1 {
			user.RoleValue = (*input.Roles)[0].Value
			if user.RoleValue == "" {
				return errSCIMInvalid
			}
		}
	}
	return nil
}

func validSCIMUser(user scimUser) bool {
	// externalId is matched to the authenticated IdP subject, never userName.
	return validSubject(user.Subject) && validSubject(user.UserName) &&
		strings.TrimSpace(user.Subject) == user.Subject && strings.TrimSpace(user.UserName) == user.UserName
}

func scimFailure(w http.ResponseWriter, err error) {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		scimProblem(w, 404, "", "SCIM user not found.")
	case errors.Is(err, errSCIMImmutable):
		scimProblem(w, 400, "mutability", "The externalId subject cannot be reassigned.")
	case errors.Is(err, errSCIMInvalid):
		scimProblem(w, 400, "invalidValue", "Provide a valid userName, immutable identity subject, and one workspace-mapped role or configured default.")
	case errors.Is(err, errSCIMConflict), errors.As(err, &pg) && pg.Code == "23505":
		scimProblem(w, 409, "uniqueness", "The subject or userName already exists or is managed outside SCIM.")
	case errors.Is(err, errSCIMLimit):
		scimProblem(w, 409, "", "The workspace SCIM user limit has been reached.")
	default:
		scimProblem(w, 503, "", "SCIM storage is temporarily unavailable.")
	}
}

func (s server) scim(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("workspace")
	cfg := s.config.scimWorkspaces[tenant]
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	if cfg.Tenant == "" || !ok || len(token) < 32 || len(token) > 256 || len(r.Header.Values("Authorization")) != 1 ||
		subtle.ConstantTimeCompare(digest[:], cfg.digest[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="Omnitrix SCIM"`)
		scimProblem(w, 401, "", "Valid workspace SCIM credentials are required.")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/ServiceProviderConfig") {
		scimReply(w, 200, map[string]any{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"patch":   map[string]any{"supported": true}, "filter": map[string]any{"supported": true, "maxResults": 100},
			"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"changePassword": map[string]bool{"supported": false}, "sort": map[string]bool{"supported": false}, "etag": map[string]bool{"supported": false},
			"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token", "description": "Workspace-scoped static bearer token", "primary": true}},
		})
		return
	}
	if r.Method == http.MethodGet && r.PathValue("user") == "" {
		s.scimList(w, r, tenant)
		return
	}
	s.scimResource(w, r, cfg)
}
