package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const jiraCommentPageSize = 25

type jiraDocument struct {
	Type    string         `json:"type"`
	Version int            `json:"version,omitempty"`
	Text    string         `json:"text,omitempty"`
	Content []jiraDocument `json:"content,omitempty"`
}

type jiraComment struct {
	ID     string
	Author struct {
		AccountID string `json:"accountId"`
	}
	Body       jiraDocument
	Visibility *json.RawMessage
	JSDPublic  *bool `json:"jsdPublic"`
}

type jiraCommentPage struct {
	Comments []jiraComment
	StartAt  int
	Total    int
}

func jiraPlainText(body jiraDocument) string {
	var text strings.Builder
	var appendNode func(jiraDocument, int)
	appendNode = func(node jiraDocument, depth int) {
		if depth > 20 || text.Len() >= 16384 {
			return
		}
		switch node.Type {
		case "text":
			text.WriteString(node.Text[:min(len(node.Text), 16384-text.Len())])
		case "hardBreak":
			text.WriteByte('\n')
		default:
			for _, child := range node.Content {
				appendNode(child, depth+1)
			}
			if node.Type == "paragraph" && text.Len() > 0 {
				text.WriteByte('\n')
			}
		}
	}
	appendNode(body, 0)
	content := []rune(strings.TrimSpace(strings.ReplaceAll(text.String(), "\x00", "")))
	return string(content[:min(len(content), 4000)])
}

func jiraCommentBody(note, reference string) jiraDocument {
	paragraph := func(text string) jiraDocument {
		if text == "" {
			return jiraDocument{Type: "paragraph"}
		}
		return jiraDocument{Type: "paragraph", Content: []jiraDocument{{Type: "text", Text: text}}}
	}
	body := jiraDocument{Type: "doc", Version: 1}
	for _, line := range strings.Split(strings.ReplaceAll(note, "\r\n", "\n"), "\n") {
		body.Content = append(body.Content, paragraph(line))
	}
	body.Content = append(body.Content, paragraph("Omnitrix reference: "+reference))
	return body
}

func findJiraReference(comment jiraComment, account, reference string) bool {
	content := comment.Body.Content
	if comment.Author.AccountID != account || len(content) == 0 {
		return false
	}
	footer := content[len(content)-1]
	return footer.Type == "paragraph" && len(footer.Content) == 1 && footer.Content[0].Type == "text" &&
		footer.Content[0].Text == "Omnitrix reference: "+reference
}

func (s server) queueJiraComment(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Note      string `json:"note"`
		RequestID string `json:"request_id"`
	}
	if !readJSON(w, r, 32<<10, &input) {
		return
	}
	input.Note = strings.TrimSpace(input.Note)
	if input.Note == "" || utf8.RuneCountInString(input.Note) > 4000 || strings.ContainsRune(input.Note, 0) || !uuidPattern.MatchString(input.RequestID) {
		problem(w, http.StatusBadRequest, "Enter a Jira comment of up to 4000 characters and a request ID.")
		return
	}
	jira := s.config.caseIntegrations[p.Tenant].Jira
	id, ctx := r.PathValue("id"), r.Context()
	if jira == nil || jira.Sync == nil {
		problem(w, http.StatusConflict, "Jira sync is unavailable for this case.")
		return
	}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var delivery string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM omnitrix.case_deliveries WHERE tenant=$1 AND case_id=$2
			AND kind='jira' AND state='delivered' AND destination=$3`, p.Tenant, id, jira.binding()).Scan(&delivery); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.jira_sync SET next_at=statement_timestamp()
			WHERE tenant=$1 AND case_id=$2 AND lease IS NULL AND failures=0`, p.Tenant, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity (tenant,id,case_id,kind,actor,note)
			VALUES($1,$2,$3,'jira_comment_out',$4,$5) ON CONFLICT (tenant,id) DO NOTHING`, p.Tenant, input.RequestID, id, p.actor(), input.Note)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var same bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.case_activity WHERE tenant=$1 AND id=$2
				AND case_id=$3 AND kind='jira_comment_out' AND actor=$4 AND note=$5)`, p.Tenant, input.RequestID, id, p.actor(), input.Note).Scan(&same); err != nil {
				return err
			}
			if !same {
				return errJiraCommentConflict
			}
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.jira_comment_outbox(tenant,activity_id,case_id,delivery_id)
			VALUES($1,$2,$3,$4)`, p.Tenant, input.RequestID, id, delivery); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "integration.jira_comment_queued", id, map[string]string{"activity_id": input.RequestID})
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errJiraCommentConflict) {
		problem(w, http.StatusConflict, "This request conflicts with the linked Jira issue or a previous comment.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusAccepted, map[string]string{"id": input.RequestID})
}

var errJiraCommentConflict = errors.New("Jira comment request conflicts")

func (s server) readJiraComments(ctx context.Context, endpoint, token string, start int) (jiraCommentPage, syncFailure) {
	var page jiraCommentPage
	result := s.jiraJSON(ctx, http.MethodGet, fmt.Sprintf("%s/comment?orderBy=created&startAt=%d&maxResults=%d", endpoint, start, jiraCommentPageSize), token, nil, &page)
	if result.code != "" {
		return page, syncFailure{result.code, result.delay}
	}
	if page.StartAt != start || page.Total < 0 || page.Comments == nil || len(page.Comments) > jiraCommentPageSize {
		return page, syncFailure{code: "unexpected_response"}
	}
	return page, syncFailure{}
}

func (s server) syncJiraComments(ctx context.Context, tenant string, job jiraSyncJob, cfg *jiraSyncConfig, endpoint, token string) (syncFailure, error) {
	page, failure := s.readJiraComments(ctx, endpoint, token, job.Offset)
	if failure.code != "" {
		return failure, nil
	}
	failure, err := s.deliverJiraComment(ctx, tenant, job, cfg, endpoint, token, page)
	if err != nil || failure.code != "" {
		return failure, err
	}
	next := page.StartAt + len(page.Comments)
	if next >= page.Total || len(page.Comments) == 0 {
		next = 0
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if err := syncFence(ctx, tx, tenant, job); err != nil {
			return err
		}
		for _, comment := range page.Comments {
			if !jiraIssueType.MatchString(comment.ID) || !jiraAccountPattern.MatchString(comment.Author.AccountID) ||
				comment.Author.AccountID == cfg.AccountID || comment.Visibility != nil ||
				(comment.JSDPublic != nil && !*comment.JSDPublic) {
				continue
			}
			note := jiraPlainText(comment.Body)
			if note == "" {
				continue
			}
			tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.jira_comments_seen(tenant,case_id,remote_id)
				VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenant, job.CaseID, comment.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.case_activity(tenant,case_id,kind,actor,note)
				VALUES($1,$2,'jira_comment_in',$3,$4)`, tenant, job.CaseID, "jira:"+comment.Author.AccountID, note); err != nil {
				return err
			}
			if err := audit(ctx, tx, tenant, "system:jira-sync", "integration.jira_comment_imported", job.CaseID,
				map[string]string{"issue_key": job.Key, "comment_id": comment.ID}); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "UPDATE omnitrix.jira_sync SET comment_offset=$3 WHERE tenant=$1 AND case_id=$2", tenant, job.CaseID, next)
		return err
	})
	return syncFailure{}, err
}

type outboundJiraComment struct {
	ID, Note  string
	Attempt   int
	Reconcile bool
}

func (s server) deliverJiraComment(ctx context.Context, tenant string, job jiraSyncJob, cfg *jiraSyncConfig, endpoint, token string, page jiraCommentPage) (syncFailure, error) {
	var out outboundJiraComment
	err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if err := syncFence(ctx, tx, tenant, job); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `WITH due AS (
			SELECT o.activity_id,o.reconcile,a.note FROM omnitrix.jira_comment_outbox o
			JOIN omnitrix.case_activity a ON a.tenant=o.tenant AND a.id=o.activity_id
			WHERE o.tenant=$1 AND o.case_id=$2 AND o.delivery_id=$3 AND o.next_at<=statement_timestamp()
			AND o.state IN ('pending','working','retrying') ORDER BY o.next_at,o.activity_id LIMIT 1 FOR UPDATE OF o
		) UPDATE omnitrix.jira_comment_outbox o SET state='working',attempt=attempt+1,reconcile=true
		FROM due WHERE o.tenant=$1 AND o.activity_id=due.activity_id
		RETURNING o.activity_id::text,o.attempt,due.reconcile,due.note`, tenant, job.CaseID, job.DeliveryID).
			Scan(&out.ID, &out.Attempt, &out.Reconcile, &out.Note)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return syncFailure{}, nil
	}
	if err != nil {
		return syncFailure{}, err
	}
	var result deliveryResult
	var remoteID string
	if out.Reconcile {
		for _, comment := range page.Comments {
			if jiraIssueType.MatchString(comment.ID) && findJiraReference(comment, cfg.AccountID, out.ID) {
				remoteID = comment.ID
				break
			}
		}
		if remoteID == "" {
			// Reconciliation may inspect the newest page even while normal imports catch up from the beginning.
			var recent struct{ Comments []jiraComment }
			result = s.jiraJSON(ctx, http.MethodGet, endpoint+"/comment?orderBy=-created&maxResults=25", token, nil, &recent)
			for _, comment := range recent.Comments {
				if jiraIssueType.MatchString(comment.ID) && findJiraReference(comment, cfg.AccountID, out.ID) {
					remoteID = comment.ID
					break
				}
			}
			if remoteID == "" && result.code == "" {
				result = deliveryResult{code: "awaiting_reconciliation", retry: true}
			}
		}
		result.reconcile = true
	} else if out.Attempt > deliveryMaxAttempts {
		result.code = "attempt_limit"
	} else {
		var created jiraComment
		result = s.jiraJSON(ctx, http.MethodPost, endpoint+"/comment", token, map[string]any{"body": jiraCommentBody(out.Note, out.ID)}, &created)
		if result.code == "" && jiraIssueType.MatchString(created.ID) {
			remoteID = created.ID
		} else {
			if result.code == "" {
				result = deliveryResult{code: "unexpected_response", retry: true}
			}
			result.reconcile = result.retry && result.code != "rate_limited"
		}
	}
	state, delay := "delivered", time.Duration(0)
	if result.code != "" {
		state = "failed"
		if result.retry && out.Attempt < deliveryMaxAttempts {
			state = "retrying"
			delay = max(time.Duration(1<<out.Attempt)*time.Second, result.delay)
		} else if result.reconcile {
			result.code = "delivery_unknown"
		}
	}
	err = s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		if err := syncFence(ctx, tx, tenant, job); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE omnitrix.jira_comment_outbox SET state=$3,next_at=statement_timestamp()+make_interval(secs=>$4),
			reconcile=$5,remote_id=nullif($6,''),error_code=nullif($7,'') WHERE tenant=$1 AND activity_id=$2`,
			tenant, out.ID, state, delay.Seconds(), result.reconcile, remoteID, result.code)
		if err != nil {
			return err
		}
		return audit(ctx, tx, tenant, "system:jira-sync", "integration.jira_comment_"+state, job.CaseID,
			map[string]any{"activity_id": out.ID, "comment_id": remoteID, "attempt": out.Attempt, "error_code": result.code})
	})
	if result.code == "rate_limited" {
		return syncFailure{result.code, result.delay}, err
	}
	return syncFailure{}, err
}
