package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const copilotVersion = 2
const copilotWindowMinutes = 15
const copilotRelatedLimit = 10

type evidenceCitation struct {
	EventID  string `json:"event_id"`
	Source   string `json:"source"`
	SourceID string `json:"source_event_id"`
	Time     int64  `json:"time"`
}

type copilotClaim struct {
	Text      string             `json:"text"`
	Citations []evidenceCitation `json:"citations"`
}

type caseSummary struct {
	Version     int            `json:"version"`
	Revision    int            `json:"case_revision"`
	LinkedCount int            `json:"linked_evidence_count"`
	Claims      []copilotClaim `json:"claims"`
	Limitations []string       `json:"limitations"`
}

type copilotFeedback struct {
	Rating  string `json:"rating"`
	Comment string `json:"comment"`
}

type summarySnapshot struct {
	ID              string           `json:"id"`
	CreatedAt       time.Time        `json:"created_at"`
	Summary         caseSummary      `json:"summary"`
	Feedback        *copilotFeedback `json:"feedback,omitempty"`
	EvidenceChanged bool             `json:"evidence_changed,omitempty"`
}

func citation(event eventRow) evidenceCitation {
	return evidenceCitation{event.ID, event.Source, event.SourceID, event.Event.Time}
}

func describeEvidence(event normalizedEvent) string {
	if event.ClassUID == 3002 && event.ActivityID != nil && *event.ActivityID == 1 && event.StatusID != nil {
		switch *event.StatusID {
		case 1:
			return "Successful sign-in"
		case 2:
			return "Failed sign-in"
		}
	}
	return fmt.Sprintf("Normalized event (class %d)", event.ClassUID)
}

func correlationReason(seed, event eventRow) string {
	if seed.Source == event.Source {
		left, right := seed.Event.Endpoint, event.Event.Endpoint
		if left == nil && right == nil && seed.Event.Actor != "" && seed.Event.Actor == event.Event.Actor {
			return "shared the same normalized actor and source"
		}
		if left != nil && right != nil && strings.EqualFold(left.TenantID, right.TenantID) {
			for _, device := range left.Devices {
				for _, observed := range right.Devices {
					if device.ID != "" && device.ID == observed.ID {
						return "shared a Defender device ID in the same provider tenant and source"
					}
				}
			}
		}
	}
	return "was correlated through configured identity or device aliases"
}

func buildCaseSummary(seed eventRow, related []eventRow, linked []graphCaseLink, revision, linkedCount int, truncated bool) caseSummary {
	summary := caseSummary{Version: copilotVersion, Revision: revision, LinkedCount: linkedCount,
		Limitations: []string{"This summary describes observed records. It does not establish compromise or intent."}}
	summary.Claims = append(summary.Claims, copilotClaim{describeEvidence(seed.Event) + " triggered the alert associated with this case.", []evidenceCitation{citation(seed)}})
	seen := map[string]bool{seed.ID: true}
	for _, link := range linked {
		event := link.event
		if seen[event.ID] {
			continue
		}
		seen[event.ID] = true
		text := " was explicitly linked to this case."
		if link.alertID != nil {
			text = " was the source event for an alert linked to this case."
		}
		summary.Claims = append(summary.Claims, copilotClaim{describeEvidence(event.Event) + text, []evidenceCitation{citation(event)}})
	}
	for _, event := range related {
		if seen[event.ID] {
			continue
		}
		summary.Claims = append(summary.Claims, copilotClaim{
			fmt.Sprintf("%s %s within %d minutes of the alert event.", describeEvidence(event.Event), correlationReason(seed, event), copilotWindowMinutes),
			[]evidenceCitation{citation(seed), citation(event)},
		})
	}
	if len(related) == 0 {
		summary.Limitations = append(summary.Limitations, "No additional events matched the available actor or device evidence in the correlation window.")
	}
	if truncated || linkedCount > len(linked) {
		summary.Limitations = append(summary.Limitations, "This summary includes a limited set of records. Open the investigation and case activity for more evidence.")
	}
	return summary
}

const summaryEvidenceCount = `(SELECT count(*) FROM omnitrix.case_activity x
	WHERE x.tenant=s.tenant AND x.case_id=s.case_id AND (x.alert_id IS NOT NULL OR x.event_id IS NOT NULL))`

const summarySelect = `SELECT s.id::text,s.created_at,s.observation,f.rating,f.comment,` + summaryEvidenceCount + `
	FROM omnitrix.copilot_summaries s LEFT JOIN omnitrix.copilot_feedback f
	ON (f.tenant,f.summary_id)=(s.tenant,s.id) AND f.actor=$3
	WHERE s.tenant=$1 AND s.case_id=$2`

func scanSnapshot(row pgx.Row) (summarySnapshot, error) {
	var snapshot summarySnapshot
	var rating, comment *string
	var count int
	err := row.Scan(&snapshot.ID, &snapshot.CreatedAt, &snapshot.Summary, &rating, &comment, &count)
	snapshot.EvidenceChanged = count != snapshot.Summary.LinkedCount
	if err == nil && rating != nil && comment != nil {
		snapshot.Feedback = &copilotFeedback{*rating, *comment}
	}
	return snapshot, err
}

func (s server) latestSummary(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	var snapshot *summarySnapshot
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		item, err := scanSnapshot(tx.QueryRow(ctx, summarySelect+" ORDER BY s.created_at DESC,s.id DESC LIMIT 1", p.Tenant, id, p.actor()))
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.cases WHERE tenant=$1 AND id=$2)`, p.Tenant, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return pgx.ErrNoRows
			}
			return nil
		}
		if err != nil {
			return err
		}
		snapshot = &item
		return audit(ctx, tx, p.Tenant, p.actor(), "copilot.summary_read", item.ID, map[string]string{"case_id": id})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, snapshot)
}

var errCopilotConflict = errors.New("copilot submission conflict")

func (s server) generateSummary(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, 1024, &input) {
		return
	}
	if !uuidPattern.MatchString(input.ID) {
		problem(w, http.StatusBadRequest, "Use a UUID for the summary request.")
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	var snapshot summarySnapshot
	status := http.StatusOK
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		reuse := func() error {
			var err error
			snapshot, err = scanSnapshot(tx.QueryRow(ctx, summarySelect+" AND s.id=$4 AND s.created_by=$3", p.Tenant, id, p.actor(), input.ID))
			return err
		}
		if err := reuse(); err == nil {
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var seed eventRow
		var revision int
		err := tx.QueryRow(ctx, `SELECT `+eventFields+`,c.revision FROM omnitrix.cases c
			JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
			JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id)
			WHERE c.tenant=$1 AND c.id=$2 FOR SHARE OF c`, p.Tenant, id).Scan(append(eventTargets(&seed), &revision)...)
		if err != nil {
			return err
		}
		entities, err := readEntityIndex(ctx, tx, p.Tenant, s.config.entities[p.Tenant])
		if err != nil {
			return err
		}
		related, truncated, err := entities.correlateEvents(ctx, tx, p.Tenant, seed, copilotWindowMinutes, copilotRelatedLimit)
		if err != nil {
			return err
		}
		linked, err := readCaseEvidenceLinks(ctx, tx, p.Tenant, id, copilotRelatedLimit)
		if err != nil {
			return err
		}
		var linkedCount int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.case_activity
			WHERE tenant=$1 AND case_id=$2 AND (alert_id IS NOT NULL OR event_id IS NOT NULL)`, p.Tenant, id).Scan(&linkedCount); err != nil {
			return err
		}
		snapshot.ID = input.ID
		snapshot.Summary = buildCaseSummary(seed, related, linked, revision, linkedCount, truncated)
		err = tx.QueryRow(ctx, `INSERT INTO omnitrix.copilot_summaries (tenant,id,case_id,created_by,observation)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT (tenant,id) DO NOTHING RETURNING created_at`,
			p.Tenant, input.ID, id, p.actor(), snapshot.Summary).Scan(&snapshot.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			if err := reuse(); errors.Is(err, pgx.ErrNoRows) {
				return errCopilotConflict
			} else {
				return err
			}
		}
		if err != nil {
			return err
		}
		status = http.StatusCreated
		return audit(ctx, tx, p.Tenant, p.actor(), "copilot.summary_created", input.ID,
			map[string]any{"case_id": id, "version": copilotVersion, "claim_count": len(snapshot.Summary.Claims), "truncated": truncated || linkedCount > len(linked)})
	})
	if errors.Is(err, errCopilotConflict) {
		problem(w, http.StatusConflict, "This summary request ID is already in use.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, status, snapshot)
}

func (s server) submitFeedback(w http.ResponseWriter, r *http.Request, p session) {
	summaryID := r.PathValue("summary")
	if !uuidPattern.MatchString(summaryID) {
		problem(w, http.StatusNotFound, "Summary not found.")
		return
	}
	var input copilotFeedback
	if !readJSON(w, r, 4096, &input) {
		return
	}
	input.Comment = strings.TrimSpace(input.Comment)
	if (input.Rating != "helpful" && input.Rating != "needs_review") || len([]rune(input.Comment)) > 500 ||
		strings.ContainsRune(input.Comment, 0) {
		problem(w, http.StatusBadRequest, "Choose a feedback rating and use at most 500 characters.")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	status := http.StatusOK
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.copilot_feedback (tenant,summary_id,actor,rating,comment)
			SELECT tenant,id,$4,$5,$6 FROM omnitrix.copilot_summaries
			WHERE tenant=$1 AND case_id=$2 AND id=$3 ON CONFLICT (tenant,summary_id,actor) DO NOTHING`,
			p.Tenant, id, summaryID, p.actor(), input.Rating, input.Comment)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var prior copilotFeedback
			err := tx.QueryRow(ctx, `SELECT f.rating,f.comment FROM omnitrix.copilot_feedback f
				JOIN omnitrix.copilot_summaries s ON (s.tenant,s.id)=(f.tenant,f.summary_id)
				WHERE s.tenant=$1 AND s.case_id=$2 AND s.id=$3 AND f.actor=$4`, p.Tenant, id, summaryID, p.actor()).Scan(&prior.Rating, &prior.Comment)
			if err != nil {
				return err
			}
			if prior != input {
				return errCopilotConflict
			}
			return nil
		}
		status = http.StatusCreated
		return audit(ctx, tx, p.Tenant, p.actor(), "copilot.feedback_recorded", summaryID, map[string]string{"case_id": id, "rating": input.Rating})
	})
	if errors.Is(err, errCopilotConflict) {
		problem(w, http.StatusConflict, "You already submitted feedback for this summary.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, status, input)
}
