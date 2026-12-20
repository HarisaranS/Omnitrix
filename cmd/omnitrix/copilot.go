package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const copilotVersion = 1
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
	Claims      []copilotClaim `json:"claims"`
	Limitations []string       `json:"limitations"`
}

type copilotFeedback struct {
	Rating  string `json:"rating"`
	Comment string `json:"comment"`
}

type summarySnapshot struct {
	ID        string           `json:"id"`
	CreatedAt time.Time        `json:"created_at"`
	Summary   caseSummary      `json:"summary"`
	Feedback  *copilotFeedback `json:"feedback,omitempty"`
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

func buildCaseSummary(seed eventRow, related []eventRow, revision int, truncated bool) caseSummary {
	summary := caseSummary{Version: copilotVersion, Revision: revision,
		Limitations: []string{"This summary describes observed records. It does not establish compromise or intent."}}
	summary.Claims = append(summary.Claims, copilotClaim{describeEvidence(seed.Event) + " triggered the alert associated with this case.", []evidenceCitation{citation(seed)}})
	if strings.TrimSpace(seed.Event.Actor) == "" {
		summary.Limitations = append(summary.Limitations, "The alert event has no normalized actor for correlation.")
	} else if len(related) == 0 {
		summary.Limitations = append(summary.Limitations, "No additional events matched the actor in the 15-minute window.")
	}
	for _, event := range related {
		summary.Claims = append(summary.Claims, copilotClaim{
			describeEvidence(event.Event) + " was recorded for the same normalized actor within 15 minutes of the alert event.",
			[]evidenceCitation{citation(seed), citation(event)},
		})
	}
	if truncated {
		summary.Limitations = append(summary.Limitations, "The timeline includes the 10 most recent matching events. Open the investigation for more evidence.")
	}
	return summary
}

const summarySelect = `SELECT s.id::text,s.created_at,s.observation,f.rating,f.comment
	FROM omnitrix.copilot_summaries s LEFT JOIN omnitrix.copilot_feedback f
	ON (f.tenant,f.summary_id)=(s.tenant,s.id) AND f.actor=$3
	WHERE s.tenant=$1 AND s.case_id=$2`

func scanSnapshot(row pgx.Row) (summarySnapshot, error) {
	var snapshot summarySnapshot
	var rating, comment *string
	err := row.Scan(&snapshot.ID, &snapshot.CreatedAt, &snapshot.Summary, &rating, &comment)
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
			WHERE c.tenant=$1 AND c.id=$2`, p.Tenant, id).Scan(append(eventTargets(&seed), &revision)...)
		if err != nil {
			return err
		}
		related, truncated, err := relatedEvents(ctx, tx, p.Tenant, seed.ID, seed.Event.Actor, seed.Event.Time, copilotWindowMinutes, copilotRelatedLimit)
		if err != nil {
			return err
		}
		snapshot.ID = input.ID
		snapshot.Summary = buildCaseSummary(seed, related, revision, truncated)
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
			map[string]any{"case_id": id, "version": copilotVersion, "event_count": len(related) + 1, "truncated": truncated})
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
