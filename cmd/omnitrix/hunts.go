package main

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type huntFilters struct {
	Expression string     `json:"expression,omitempty"`
	Query      string     `json:"q"`
	Actor      string     `json:"actor"`
	Source     string     `json:"source"`
	Period     string     `json:"period"`
	From       *time.Time `json:"from,omitempty"`
	To         *time.Time `json:"to,omitempty"`
}
type savedHunt struct {
	ID      string      `json:"id,omitempty"`
	Name    string      `json:"name"`
	Filters huntFilters `json:"filters"`
}

func (f huntFilters) valid() bool {
	if _, err := parseHunt(f.Expression); err != nil {
		return false
	}
	if !validEventFilters(f.Query, f.Actor, f.Source) {
		return false
	}
	switch f.Period {
	case "1h", "6h", "24h", "7d":
		return f.From == nil && f.To == nil
	case "custom":
		return f.From != nil && f.To != nil && f.From.Before(*f.To) && f.To.Sub(*f.From) <= 7*24*time.Hour
	}
	return false
}

func (s server) hunts(w http.ResponseWriter, r *http.Request, p session) {
	ctx := r.Context()
	var item savedHunt
	if r.Method == http.MethodPost {
		if !readJSON(w, r, 8192, &item) {
			return
		}
		item.Name = strings.TrimSpace(item.Name)
		if item.ID != "" || item.Name == "" || utf8.RuneCountInString(item.Name) > 80 || strings.IndexFunc(item.Name, unicode.IsControl) >= 0 || !item.Filters.valid() {
			problem(w, 400, "Provide a valid hunt name, filters and a window of up to seven days.")
			return
		}
	}
	list := []savedHunt{}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		switch r.Method {
		case http.MethodGet:
			rows, err := tx.Query(ctx, `SELECT id::text,name,filters FROM omnitrix.saved_hunts WHERE tenant=$1 AND provider=$2 AND subject=$3 ORDER BY lower(name)`, p.Tenant, p.Provider, p.Subject)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var h savedHunt
				if err := rows.Scan(&h.ID, &h.Name, &h.Filters); err != nil {
					return err
				}
				list = append(list, h)
			}
			return rows.Err()
		case http.MethodDelete:
			id := r.PathValue("id")
			tag, err := tx.Exec(ctx, `DELETE FROM omnitrix.saved_hunts WHERE tenant=$1 AND provider=$2 AND subject=$3 AND id=$4`, p.Tenant, p.Provider, p.Subject, id)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return pgx.ErrNoRows
			}
			return auditRead(ctx, tx, p, "hunt.deleted", id, struct{}{})
		default:
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,47))`, p.Tenant+":"+p.Provider+":"+p.Subject); err != nil {
				return err
			}
			err := tx.QueryRow(ctx, `INSERT INTO omnitrix.saved_hunts(tenant,provider,subject,name,filters)
 SELECT $1,$2,$3,$4,$5 WHERE (SELECT count(*) FROM omnitrix.saved_hunts WHERE tenant=$1 AND provider=$2 AND subject=$3)<40
 ON CONFLICT DO NOTHING RETURNING id::text`, p.Tenant, p.Provider, p.Subject, item.Name, item.Filters).Scan(&item.ID)
			if err != nil {
				return err
			}
			return auditRead(ctx, tx, p, "hunt.saved", item.ID, struct{}{})
		}
	})
	if errors.Is(err, pgx.ErrNoRows) {
		if r.Method == http.MethodPost {
			problem(w, 409, "Choose a unique name and keep up to 40 saved hunts.")
		} else {
			problem(w, 404, "Saved hunt not found.")
		}
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		reply(w, 200, list)
	case http.MethodPost:
		reply(w, 201, item)
	default:
		reply(w, 200, struct{}{})
	}
}
