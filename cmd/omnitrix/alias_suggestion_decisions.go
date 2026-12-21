package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type aliasPair [2]entityAlias

func canonicalAliasPair(first, second entityAlias) aliasPair {
	if first.Source > second.Source {
		first, second = second, first
	}
	return aliasPair{first, second}
}

type aliasEvidenceRef struct {
	EventID string      `json:"event_id"`
	Alias   entityAlias `json:"alias"`
}

func validAliasEvidence(evidence []aliasEvidenceRef) bool {
	return len(evidence) == 2 && uuidPattern.MatchString(evidence[0].EventID) &&
		uuidPattern.MatchString(evidence[1].EventID) && evidence[0].EventID != evidence[1].EventID &&
		sameAliasSignal(evidence[0].Alias, evidence[1].Alias)
}

func verifyAliasEvidence(ctx context.Context, tx pgx.Tx, tenant string, refs []aliasEvidenceRef) ([2]aliasObservation, error) {
	var observations [2]aliasObservation
	events, err := readAliasObservations(ctx, tx, tenant, time.Now().Add(-aliasLookback),
		[]string{refs[0].EventID, refs[1].EventID})
	if err != nil {
		return observations, err
	}
	if len(events) != 2 {
		return observations, errAliasEvidence
	}
	for i, ref := range refs {
		found := false
		for _, event := range events {
			if event.ID == ref.EventID && containsSuggestedAlias(event, ref.Alias) {
				observations[i] = aliasObservation{Alias: ref.Alias, EventID: event.ID, SourceID: event.SourceID, Time: event.Event.Time}
				found = true
				break
			}
		}
		if !found {
			return observations, errAliasEvidence
		}
	}
	return observations, nil
}

type aliasSuggestionDecision struct {
	ID        string              `json:"id"`
	CreatedAt time.Time           `json:"created_at"`
	Actor     string              `json:"actor"`
	Decision  string              `json:"decision"`
	Evidence  [2]aliasObservation `json:"evidence"`
	Reason    *string             `json:"reason,omitempty"`
	EntityID  *string             `json:"entity_id,omitempty"`
}

var errAliasRejected = errors.New("alias suggestion already rejected")

func writeAliasDecision(ctx context.Context, tx pgx.Tx, p session, decision string, pair aliasPair,
	evidence [2]aliasObservation, reason, entityID *string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO omnitrix.alias_suggestion_decisions (tenant,actor,decision,pair,evidence,reason,entity_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
		p.Tenant, p.actor(), decision, pair, evidence, reason, entityID).Scan(&id)
	return id, err
}

func aliasRejected(ctx context.Context, tx pgx.Tx, tenant string, pair aliasPair) (bool, error) {
	var rejected bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM omnitrix.alias_suggestion_decisions
		WHERE tenant=$1 AND decision='rejected' AND pair=$2)`, tenant, pair).Scan(&rejected)
	return rejected, err
}

func readRejectedAliases(ctx context.Context, tx pgx.Tx, tenant string, aliases []entityAlias) (map[aliasPair]bool, error) {
	rows, err := tx.Query(ctx, `WITH observed AS MATERIALIZED (SELECT value AS alias FROM jsonb_array_elements($2::jsonb))
		SELECT d.pair FROM observed a JOIN omnitrix.alias_suggestion_decisions d ON d.pair->0=a.alias
		JOIN observed b ON b.alias=d.pair->1 WHERE d.tenant=$1 AND d.decision='rejected' `, tenant, aliases)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[aliasPair]bool)
	for rows.Next() {
		var pair aliasPair
		if err := rows.Scan(&pair); err != nil {
			return nil, err
		}
		result[pair] = true
	}
	return result, rows.Err()
}

func (s server) rejectAliasSuggestion(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Evidence []aliasEvidenceRef `json:"evidence"`
		Reason   string             `json:"reason"`
	}
	if !readJSON(w, r, 8192, &input) {
		return
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if !validAliasEvidence(input.Evidence) || input.Reason == "" || utf8.RuneCountInString(input.Reason) > 500 ||
		strings.ContainsFunc(input.Reason, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) {
		problem(w, http.StatusBadRequest, "Choose two matching observations and enter a reason of 1–500 characters.")
		return
	}
	ctx := r.Context()
	pair := canonicalAliasPair(input.Evidence[0].Alias, input.Evidence[1].Alias)
	var decisionID string
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := lockSetup(ctx, tx, p.Tenant); err != nil {
			return err
		}
		if rejected, err := aliasRejected(ctx, tx, p.Tenant, pair); err != nil {
			return err
		} else if rejected {
			return errAliasRejected
		}
		evidence, err := verifyAliasEvidence(ctx, tx, p.Tenant, input.Evidence)
		if err != nil {
			return err
		}
		items, err := readWorkspaceEntities(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		if _, ok := newSuggestionAssignments(s.config.entities[p.Tenant], items).target(pair[0], pair[1]); !ok {
			return errWorkspaceAliasConflict
		}
		decisionID, err = writeAliasDecision(ctx, tx, p, "rejected", pair, evidence, &input.Reason, nil)
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "entity.alias_suggestion_rejected", decisionID, map[string]any{
			"reason": input.Reason, "event_ids": []string{evidence[0].EventID, evidence[1].EventID},
		})
	})
	if err != nil {
		aliasDecisionError(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": decisionID})
}

func aliasDecisionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errAliasEvidence):
		problem(w, http.StatusConflict, "The observations are unavailable or no longer support this suggestion. Refresh suggestions.")
	case errors.Is(err, errAliasRejected):
		problem(w, http.StatusConflict, "This alias pair was already rejected.")
	case errors.Is(err, errWorkspaceAliasConflict):
		problem(w, http.StatusConflict, "Alias assignments changed or the entity is unavailable. Refresh suggestions.")
	default:
		dbError(w, err)
	}
}

func (s server) listAliasSuggestionHistory(w http.ResponseWriter, r *http.Request, p session) {
	const pageSize = 30
	before := r.URL.Query().Get("before")
	if before != "" && !uuidPattern.MatchString(before) {
		problem(w, http.StatusBadRequest, "Invalid history cursor.")
		return
	}
	result := struct {
		Items []aliasSuggestionDecision `json:"items"`
		Next  string                    `json:"next,omitempty"`
	}{Items: []aliasSuggestionDecision{}}
	ctx := r.Context()
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text,created_at,actor,decision,evidence,reason,entity_id
			FROM omnitrix.alias_suggestion_decisions WHERE tenant=$1
			AND ($2='' OR (created_at,id)<(SELECT created_at,id FROM omnitrix.alias_suggestion_decisions
				WHERE tenant=$1 AND id=nullif($2,'')::uuid))
			ORDER BY created_at DESC,id DESC LIMIT $3`, p.Tenant, before, pageSize+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[aliasSuggestionDecision])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > pageSize {
		result.Items = result.Items[:pageSize]
		result.Next = result.Items[pageSize-1].ID
	}
	reply(w, http.StatusOK, result)
}
