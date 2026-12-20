package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fixtureTransport struct {
	backend http.RoundTripper
	target  *url.URL
}

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Host {
	case "hooks.slack.com", "api.atlassian.com":
	default:
		return nil, fmt.Errorf("unexpected test provider host")
	}
	copy := req.Clone(req.Context())
	copy.Host = req.URL.Host
	copy.URL.Scheme, copy.URL.Host = f.target.Scheme, f.target.Host
	return f.backend.RoundTrip(copy)
}

func TestCaseIntegrations(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE for case integrations")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenant, other := "outbound-"+suffix, "elsewhere-"+suffix
	const intake = "integration-test-collector-token-000"
	const jiraToken = "fixture-scoped-atlassian-token"
	const cloudID = "2a4485a8-02bf-44d7-b4ef-af330e9911c5"
	const slackPath = "/services/T123/B123/FakeWebhookToken"
	dir := t.TempDir()
	hookFile, jiraFile := filepath.Join(dir, "slack"), filepath.Join(dir, "jira")
	for file, value := range map[string]string{hookFile: "https://hooks.slack.com" + slackPath, jiraFile: jiraToken} {
		if err := os.WriteFile(file, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(map[string]any{
		"tenants":    []string{tenant, other},
		"collectors": []collector{{Tenant: tenant, Source: "fixture", Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(intake)))}},
		"memberships": []membership{
			{Subject: "owner", Tenant: tenant, Role: "analyst", JiraTicketCreation: true},
			{Subject: "other-analyst", Tenant: tenant, Role: "analyst"},
			{Subject: "owner", Tenant: other, Role: "analyst", JiraTicketCreation: true},
		},
		"case_integrations": caseIntegrationConfig{CaseOrigin: "https://soc.example.invalid", Tenants: []caseIntegration{
			{Tenant: tenant, SlackWebhookFile: hookFile, Jira: &jiraDestination{
				Site: "https://example.atlassian.net", CloudID: cloudID, ProjectKey: "SOC", IssueTypeID: "10001", TokenFile: jiraFile,
				Sync: &jiraSyncConfig{AccountID: "sync-account", StatusIDs: map[string]string{"open": "100", "investigating": "101", "confirmed": "102", "benign": "103"}},
			}},
			{Tenant: other, Jira: &jiraDestination{
				Site: "https://example.atlassian.net", CloudID: cloudID, ProjectKey: "OTHER", IssueTypeID: "10001", TokenFile: jiraFile,
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	var slackCalls, creates, searches atomic.Int32
	var issueLabel atomic.Value
	var remoteStatus, postedComment atomic.Value
	var transitions, commentWrites atomic.Int32
	remoteStatus.Store("100")
	jiraBase := "/ex/jira/" + cloudID + "/rest/api/3/"
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if r.Host == "api.atlassian.com" && (r.URL.Path == jiraBase+"myself" || strings.HasPrefix(r.URL.Path, jiraBase+"issue/SOC-41")) {
			if r.Header.Get("Authorization") != "Bearer "+jiraToken {
				w.WriteHeader(401)
				return
			}
			switch r.URL.Path {
			case jiraBase + "myself":
				reply(w, 200, map[string]string{"accountId": "sync-account"})
			case jiraBase + "issue/SOC-41":
				reply(w, 200, map[string]any{"key": "SOC-41", "fields": map[string]any{
					"project": map[string]string{"key": "SOC"}, "status": map[string]any{"id": remoteStatus.Load()},
				}})
			case jiraBase + "issue/SOC-41/transitions":
				if r.Method == http.MethodGet {
					reply(w, 200, map[string]any{"transitions": []any{map[string]any{"id": "501", "to": map[string]string{"id": "101"}}}})
					return
				}
				if transitions.Add(1) == 1 {
					w.Header().Set("Retry-After", "15")
					w.WriteHeader(429)
					return
				}
				if !strings.Contains(string(body), `"id":"501"`) {
					t.Error("wrong transition")
					w.WriteHeader(400)
					return
				}
				remoteStatus.Store("101")
				w.WriteHeader(204)
			case jiraBase + "issue/SOC-41/comment":
				if r.Method == http.MethodPost {
					commentWrites.Add(1)
					var input struct{ Body jiraDocument }
					if json.Unmarshal(body, &input) != nil || !strings.Contains(jiraPlainText(input.Body), "Shared analyst update") ||
						strings.Contains(jiraPlainText(input.Body), "private disposition") {
						t.Error("unexpected outbound Jira comment")
						w.WriteHeader(400)
						return
					}
					postedComment.Store(input.Body)
					w.WriteHeader(503) // Comment exists even though the provider response failed.
					return
				}
				comments := []any{
					map[string]any{"id": "6001", "author": map[string]string{"accountId": "jira-analyst"}, "body": jiraCommentBody("Public Jira update", "fixture")},
					map[string]any{"id": "6002", "author": map[string]string{"accountId": "jira-analyst"}, "body": jiraCommentBody("Restricted Jira update", "fixture"),
						"visibility": map[string]string{"type": "role", "value": "Administrators"}},
				}
				if sent := postedComment.Load(); sent != nil {
					comments = append(comments, map[string]any{"id": "6003", "author": map[string]string{"accountId": "sync-account"}, "body": sent})
				}
				reply(w, 200, map[string]any{"comments": comments, "startAt": 0, "total": len(comments)})
			default:
				w.WriteHeader(404)
			}
			return
		}
		if err != nil || r.Method != http.MethodPost || strings.Contains(string(body), "fixture-private-evidence") ||
			!strings.Contains(string(body), tenant) && !strings.HasSuffix(r.URL.Path, "/search/jql") {
			t.Error("provider received an invalid request")
			w.WriteHeader(400)
			return
		}
		if r.Host == "hooks.slack.com" && r.URL.Path == slackPath {
			if r.Header.Get("Authorization") != "" {
				t.Error("Jira credentials were forwarded to Slack")
			}
			if slackCalls.Add(1) == 1 {
				w.Header().Set("Retry-After", "9")
				w.WriteHeader(429)
				return
			}
			_, _ = io.WriteString(w, "ok")
			return
		}
		if r.Host != "api.atlassian.com" || r.Header.Get("Authorization") != "Bearer "+jiraToken {
			t.Error("unexpected Jira destination or authorization")
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/ex/jira/" + cloudID + "/rest/api/3/issue":
			var input struct {
				Fields struct {
					Labels  []string
					Project struct{ Key string }
				}
			}
			if json.Unmarshal(body, &input) != nil || input.Fields.Project.Key != "SOC" || len(input.Fields.Labels) != 1 {
				t.Error("invalid Jira issue payload")
				w.WriteHeader(400)
				return
			}
			if creates.Add(1) == 1 {
				w.Header().Set("Retry-After", "11")
				w.WriteHeader(429)
				return
			}
			issueLabel.Store(input.Fields.Labels[0])
			w.WriteHeader(503) // The provider stored the issue but the create response was lost.
		case "/ex/jira/" + cloudID + "/rest/api/3/search/jql":
			label, _ := issueLabel.Load().(string)
			var input struct{ JQL string }
			if json.Unmarshal(body, &input) != nil || label == "" || input.JQL != "project = \"SOC\" AND labels = \""+label+"\"" {
				t.Error("Jira reconciliation searched outside the original job")
				w.WriteHeader(400)
				return
			}
			if searches.Add(1) == 1 {
				_, _ = io.WriteString(w, `{"issues":[]}`)
				return
			}
			_, _ = io.WriteString(w, `{"issues":[{"key":"SOC-41"}]}`)
		default:
			t.Error("unexpected Jira endpoint")
			w.WriteHeader(404)
		}
	}))
	defer provider.Close()
	target, _ := url.Parse(provider.URL)
	client := &http.Client{Transport: fixtureTransport{provider.Client().Transport, target}, Timeout: 3 * time.Second, CheckRedirect: noRedirect}
	s := server{db: store{pool}, config: cfg, proxySecret: "integration-test-proxy-secret", integrationHTTP: client}
	app := httptest.NewServer(s.routes(http.NotFoundHandler()))
	defer app.Close()
	call := func(method, path, subject, body string, want int, result any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, app.URL+"/api/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+intake)
		req.Header.Set("X-Omnitrix-Subject", subject)
		req.Header.Set("X-Omnitrix-Proxy-Secret", s.proxySecret)
		req.Header.Set("X-Omnitrix-Request", "analyst-console")
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.StatusCode, want, body)
		}
		if result != nil {
			if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
				t.Fatal(err)
			}
		}
	}
	call("POST", "ingest/events", "", fmt.Sprintf(`{"records":[{"id":"fixture-1","event":{"schema_version":"1.3.0",
		"time":%d,"class_uid":3002,"activity_id":1,"status_id":2,"message":"fixture-private-evidence"}}]}`, time.Now().UnixMilli()), 200, nil)
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.db.process(ctx, tenant, rules); err != nil || n != 1 {
		t.Fatalf("process detection: %d %v", n, err)
	}
	var alerts page[alertRow]
	workspace := "tenants/" + tenant
	call("GET", workspace+"/alerts", "owner", "", 200, &alerts)
	if len(alerts.Items) != 1 {
		t.Fatalf("expected one alert: %+v", alerts)
	}
	var opened caseRow
	call("POST", workspace+"/alerts/"+alerts.Items[0].ID+"/case", "owner", "{}", 201, &opened)
	change := func(sql string, args ...any) {
		t.Helper()
		if err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	change("UPDATE omnitrix.cases SET sla_deadline=statement_timestamp()-interval '1 second' WHERE tenant=$1 AND id=$2", tenant, opened.ID)
	if err := s.escalateCases(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	path := workspace + "/cases/" + opened.ID + "/integrations"
	call("POST", path+"/jira", "other-analyst", "{}", 403, nil)
	call("POST", "tenants/"+other+"/cases/"+opened.ID+"/integrations/jira", "owner", "{}", 404, nil)
	call("POST", path+"/jira", "owner", "{}", 202, nil)
	call("POST", path+"/jira", "owner", "{}", 200, nil)

	step := func() {
		t.Helper()
		if ok, err := s.deliverCaseJob(ctx, tenant); err != nil || !ok {
			t.Fatalf("delivery step: %t %v", ok, err)
		}
	}
	step()
	step()
	var result struct{ Items []deliveryStatus }
	call("GET", path, "owner", "", 200, &result)
	if len(result.Items) != 2 {
		t.Fatalf("expected Slack and Jira: %+v", result)
	}
	for _, item := range result.Items {
		if item.State != "retrying" || item.Next == nil || time.Until(*item.Next) < 7*time.Second {
			t.Fatalf("Retry-After not honored: %+v", item)
		}
	}
	if ok, err := s.deliverCaseJob(ctx, tenant); err != nil || ok {
		t.Fatalf("retry was eligible early: %t %v", ok, err)
	}
	for range 3 {
		change("UPDATE omnitrix.case_deliveries SET available_at=statement_timestamp() WHERE tenant=$1 AND state='retrying'", tenant)
		for {
			ok, err := s.deliverCaseJob(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				break
			}
		}
	}
	call("GET", path, "owner", "", 200, &result)
	if len(result.Items) != 2 || result.Items[0].State != "delivered" || result.Items[1].State != "delivered" ||
		result.Items[0].IssueURL == nil || *result.Items[0].IssueURL != "https://example.atlassian.net/browse/SOC-41" ||
		slackCalls.Load() != 2 || creates.Load() != 2 || searches.Load() != 2 {
		t.Fatalf("unexpected provider results: %+v, calls %d/%d/%d", result, slackCalls.Load(), creates.Load(), searches.Load())
	}
	var activity page[caseActivityEntry]
	timeline := workspace + "/cases/" + opened.ID + "/timeline"
	call("GET", timeline, "owner", "", 200, &activity)
	counts := map[string]int{}
	for _, entry := range activity.Items {
		counts[entry.Kind]++
		if entry.Kind == "integration.jira_delivered" &&
			(entry.Detail.IssueKey == nil || *entry.Detail.IssueKey != "SOC-41" || entry.Detail.IssueURL == nil) {
			t.Fatalf("delivery activity did not link the issue: %+v", entry)
		}
	}
	if counts["integration.slack_delivered"] != 1 || counts["integration.jira_delivered"] != 1 ||
		counts["integration.slack_retrying"] != 1 || counts["integration.jira_retrying"] != 3 ||
		counts["case.sla_escalated"] != 1 {
		t.Fatalf("missing Slack, Jira or SLA timeline activity: %+v", counts)
	}
	call("GET", "tenants/"+other+"/cases/"+opened.ID+"/timeline", "owner", "", 404, nil)
	if err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var queued, delivered, retried int
		err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action LIKE 'integration.%_queued'),
			count(*) FILTER (WHERE action LIKE 'integration.%_delivered'),
			count(*) FILTER (WHERE action LIKE 'integration.%_retrying') FROM omnitrix.audit WHERE tenant=$1 AND resource=$2`,
			tenant, opened.ID).Scan(&queued, &delivered, &retried)
		if err == nil && (queued != 2 || delivered != 2 || retried != 4) {
			return fmt.Errorf("unexpected audit counts %d/%d/%d", queued, delivered, retried)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	poll := func() {
		t.Helper()
		change("UPDATE omnitrix.jira_sync SET next_at=statement_timestamp() WHERE tenant=$1 AND lease IS NULL", tenant)
		ok, err := s.syncJiraCase(ctx, tenant, *cfg.caseIntegrations[tenant].Jira)
		if err != nil || !ok {
			t.Fatalf("Jira sync step: %t %v", ok, err)
		}
	}
	poll()
	casePath := workspace + "/cases/" + opened.ID
	call("PATCH", casePath, "owner", fmt.Sprintf(`{"status":"investigating","note":"private disposition","revision":%d}`, opened.Revision), 200, nil)
	poll()
	var errorCode *string
	var waitSeconds float64
	if err := s.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT error_code,extract(epoch FROM next_at-statement_timestamp())::double precision
			FROM omnitrix.jira_sync WHERE tenant=$1 AND case_id=$2`, tenant, opened.ID).Scan(&errorCode, &waitSeconds)
	}); err != nil || errorCode == nil || *errorCode != "rate_limited" || waitSeconds < 12 {
		t.Fatalf("Jira rate limit not honored: %v %f %v", errorCode, waitSeconds, err)
	}
	poll()
	remoteStatus.Store("102")
	poll()
	var updated caseRow
	call("GET", casePath, "owner", "", 200, &updated)
	if updated.Status != "confirmed" || updated.Note != "private disposition" {
		t.Fatalf("Jira disposition did not preserve notes: %+v", updated)
	}
	poll()
	var after caseRow
	call("GET", casePath, "owner", "", 200, &after)
	if after.Revision != updated.Revision || transitions.Load() != 2 {
		t.Fatal("status synchronization echoed a transition")
	}

	post := `{"note":"Shared analyst update","request_id":"b36cb14b-57a6-4ee8-881c-bebc4569f05f"}`
	call("POST", path+"/jira/comments", "other-analyst", post, 403, nil)
	call("POST", "tenants/"+other+"/cases/"+opened.ID+"/integrations/jira/comments", "owner", post, 409, nil)
	call("POST", path+"/jira/comments", "owner", post, 202, nil)
	call("POST", path+"/jira/comments", "owner", post, 202, nil)
	poll()
	change("UPDATE omnitrix.jira_comment_outbox SET next_at=statement_timestamp() WHERE tenant=$1 AND case_id=$2", tenant, opened.ID)
	poll()
	poll()
	call("GET", timeline, "owner", "", 200, &activity)
	counts = map[string]int{}
	for _, entry := range activity.Items {
		counts[entry.Kind]++
		if entry.Kind == "jira_comment_in" && (entry.Detail.Note == nil || !strings.Contains(*entry.Detail.Note, "Public Jira update")) {
			t.Fatalf("unexpected imported comment: %+v", entry)
		}
	}
	for _, kind := range []string{"jira_comment_in", "jira_comment_out", "integration.jira_comment_delivered", "integration.jira_comment_retrying",
		"integration.jira_status_imported", "integration.jira_status_exported"} {
		if counts[kind] != 1 {
			t.Fatalf("unexpected Jira timeline counts: %+v", counts)
		}
	}
	if commentWrites.Load() != 1 {
		t.Fatalf("ambiguous comment was posted more than once: %d", commentWrites.Load())
	}

}
