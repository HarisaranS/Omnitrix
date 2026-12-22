package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type scimPatch struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

func (patch scimPatch) apply(user *scimUser) error {
	for _, op := range patch.Operations {
		var input scimUserInput
		action, path := strings.ToLower(op.Op), strings.ToLower(op.Path)
		if action == "remove" && path == "roles" {
			user.RoleValue = ""
			continue
		}
		if action != "replace" && action != "add" {
			return errSCIMInvalid
		}
		var err error
		switch path {
		case "":
			err = json.Unmarshal(op.Value, &input)
		case "active":
			err = json.Unmarshal(op.Value, &input.Active)
			if input.Active == nil {
				return errSCIMInvalid
			}
		case "username":
			err = json.Unmarshal(op.Value, &input.UserName)
			if input.UserName == nil {
				return errSCIMInvalid
			}
		case "externalid":
			err = json.Unmarshal(op.Value, &input.ExternalID)
			if input.ExternalID == nil {
				return errSCIMInvalid
			}
		case "roles":
			err = json.Unmarshal(op.Value, &input.Roles)
			if input.Roles == nil {
				return errSCIMInvalid
			}
		default:
			return errSCIMInvalid
		}
		if err != nil || (input.UserName == nil && input.ExternalID == nil && input.Active == nil && input.Roles == nil) {
			return errSCIMInvalid
		}
		if err := applySCIMInput(user, input); err != nil {
			return err
		}
	}
	return nil
}

func (s server) scimResource(w http.ResponseWriter, r *http.Request, cfg scimWorkspace) {
	id := r.PathValue("user")
	if id != "" && !uuidPattern.MatchString(id) {
		scimFailure(w, pgx.ErrNoRows)
		return
	}
	method := r.Method
	var input scimUserInput
	var patch scimPatch
	switch method {
	case http.MethodPost, http.MethodPut:
		if !scimRead(w, r, &input) {
			return
		}
		if !slices.Contains(input.Schemas, scimCore) || input.UserName == nil {
			scimFailure(w, errSCIMInvalid)
			return
		}
	case http.MethodPatch:
		if !scimRead(w, r, &patch) {
			return
		}
		if !slices.Contains(patch.Schemas, scimMessages+"PatchOp") || len(patch.Operations) == 0 || len(patch.Operations) > 20 {
			scimFailure(w, errSCIMInvalid)
			return
		}
	case http.MethodGet, http.MethodDelete:
	default:
		scimProblem(w, 405, "", "Unsupported SCIM method.")
		return
	}

	tenant, ctx := cfg.Tenant, r.Context()
	var user scimUser
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if method != http.MethodGet {
			if err := lockSetup(ctx, tx, tenant); err != nil {
				return err
			}
		}
		if id != "" {
			var err error
			user, err = scanSCIMUser(tx.QueryRow(ctx, "SELECT "+scimUserColumns+" FROM omnitrix.scim_users WHERE tenant=$1 AND id=$2", tenant, id))
			if err != nil {
				return err
			}
		}
		before := user
		switch method {
		case http.MethodGet:
			return nil
		case http.MethodDelete:
			if _, err := tx.Exec(ctx, "DELETE FROM omnitrix.scim_users WHERE tenant=$1 AND id=$2", tenant, id); err != nil {
				return err
			}
			return audit(ctx, tx, tenant, "scim:provisioner", "scim.user_deleted", id, map[string]any{"subject": user.Subject, "previous_role": cfg.role(user.RoleValue), "previous_active": user.Active})
		case http.MethodPatch:
			if err := patch.apply(&user); err != nil {
				return err
			}
		default:
			// PUT replaces assigned roles. Omitted active preserves the prior
			// state, and newly provisioned users require explicit activation.
			user.RoleValue = ""
			if err := applySCIMInput(&user, input); err != nil {
				return err
			}
		}
		if !validSCIMUser(user) || (!scimRole(cfg.role(user.RoleValue)) && (user.Active || before.ID == "" || user.RoleValue != before.RoleValue)) {
			return errSCIMInvalid
		}
		if method == http.MethodPost {
			if err := s.canProvisionSCIM(ctx, tx, tenant, user.Subject); err != nil {
				return err
			}
			var err error
			user, err = scanSCIMUser(tx.QueryRow(ctx, `INSERT INTO omnitrix.scim_users (tenant,subject,user_name,role_value,active)
				VALUES ($1,$2,$3,$4,$5) RETURNING `+scimUserColumns, tenant, user.Subject, user.UserName, user.RoleValue, user.Active))
			if err != nil {
				return err
			}
		} else {
			if before == user {
				return nil
			}
			var err error
			user, err = scanSCIMUser(tx.QueryRow(ctx, `UPDATE omnitrix.scim_users SET user_name=$3,role_value=$4,active=$5,
				updated_at=statement_timestamp() WHERE tenant=$1 AND id=$2 RETURNING `+scimUserColumns,
				tenant, id, user.UserName, user.RoleValue, user.Active))
			if err != nil {
				return err
			}
		}
		return audit(ctx, tx, tenant, "scim:provisioner", "scim.user_saved", user.ID, map[string]any{
			"subject": user.Subject, "active": user.Active, "role": cfg.role(user.RoleValue), "previous_active": before.Active, "previous_role": cfg.role(before.RoleValue),
		})
	})
	if err != nil {
		scimFailure(w, err)
		return
	}
	switch method {
	case http.MethodPost:
		w.Header().Set("Location", scimLocation(tenant, user.ID))
		scimReply(w, 201, user.resource(tenant))
	case http.MethodDelete:
		w.WriteHeader(204)
	default:
		scimReply(w, 200, user.resource(tenant))
	}
}

func (s server) canProvisionSCIM(ctx context.Context, tx pgx.Tx, tenant, subject string) error {
	if s.config.bySubject[subject][tenant] != "" || s.config.delegated[subject][tenant].Tenant != "" {
		return errSCIMConflict
	}
	var managed, capacity bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.setup_members WHERE tenant=$1 AND subject=$2),
		(SELECT count(*) < 10000 FROM omnitrix.scim_users WHERE tenant=$1)`, tenant, subject).Scan(&managed, &capacity); err != nil {
		return err
	}
	if managed {
		return errSCIMConflict
	}
	if !capacity {
		return errSCIMLimit
	}
	return nil
}

func scimFilter(filter string) (string, string, error) {
	if filter == "" {
		return "", "", nil
	}
	field, rest, ok := strings.Cut(strings.TrimSpace(filter), " ")
	if !ok {
		return "", "", errSCIMInvalid
	}
	operator, value, ok := strings.Cut(strings.TrimSpace(rest), " ")
	if !ok || !strings.EqualFold(operator, "eq") {
		return "", "", errSCIMInvalid
	}
	var decoded string
	if json.Unmarshal([]byte(strings.TrimSpace(value)), &decoded) != nil || !validSubject(decoded) {
		return "", "", errSCIMInvalid
	}
	switch strings.ToLower(field) {
	case "username":
		return "username", decoded, nil
	case "externalid":
		return "subject", decoded, nil
	case "id":
		return "id", decoded, nil
	default:
		return "", "", errSCIMInvalid
	}
}

func (s server) scimList(w http.ResponseWriter, r *http.Request, tenant string) {
	query := r.URL.Query()
	field, value, err := scimFilter(query.Get("filter"))
	if err != nil {
		scimProblem(w, 400, "invalidFilter", "Use equality on userName, externalId, or id.")
		return
	}
	start, count := 1, 100
	for name, target := range map[string]*int{"startIndex": &start, "count": &count} {
		if raw := query.Get(name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				scimProblem(w, 400, "invalidValue", "Pagination requires integer values.")
				return
			}
			*target = n
		}
	}
	start, count = max(1, start), min(100, max(0, count))
	resources := []map[string]any{}
	total := 0
	ctx := r.Context()
	err = s.db.transactionOptions(ctx, tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		const filterSQL = ` FROM omnitrix.scim_users WHERE tenant=$1 AND
			($2='' OR $2='username' AND lower(user_name)=lower($3) OR $2='subject' AND subject=$3 OR $2='id' AND id::text=$3)`
		if err := tx.QueryRow(ctx, "SELECT count(*)"+filterSQL, tenant, field, value).Scan(&total); err != nil {
			return err
		}
		if count == 0 || start > total {
			return nil
		}
		rows, err := tx.Query(ctx, "SELECT "+scimUserColumns+filterSQL+" ORDER BY lower(user_name),id OFFSET $4 LIMIT $5", tenant, field, value, start-1, count)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			user, err := scanSCIMUser(rows)
			if err != nil {
				return err
			}
			resources = append(resources, user.resource(tenant))
		}
		return rows.Err()
	})
	if err != nil {
		scimFailure(w, err)
		return
	}
	scimReply(w, 200, map[string]any{"schemas": []string{scimMessages + "ListResponse"}, "totalResults": total,
		"startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
}

func readManagedSCIMRole(ctx context.Context, tx pgx.Tx, tenant, subject string, cfg scimWorkspace) (string, bool, error) {
	var roleValue string
	var active bool
	err := tx.QueryRow(ctx, "SELECT role_value,active FROM omnitrix.scim_users WHERE tenant=$1 AND subject=$2", tenant, subject).Scan(&roleValue, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !active {
		return "", true, nil
	}
	return cfg.role(roleValue), true, nil
}
