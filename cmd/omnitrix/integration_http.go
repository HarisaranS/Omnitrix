package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	slackHookPattern = regexp.MustCompile(`^https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+$`)
	jiraIssueKey     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,19}-[1-9][0-9]{0,19}$`)
	apiTokenPattern  = regexp.MustCompile(`^[A-Za-z0-9._~+/=:-]+$`)
)

func readIntegrationSecret(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return "", errors.New("invalid integration secret file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return "", errors.New("could not read integration secret")
	}
	return strings.TrimSpace(string(data)), nil
}

func (s server) sendCaseDelivery(ctx context.Context, tenant string, job deliveryJob) deliveryResult {
	cfg := s.config.caseIntegrations[tenant]
	if s.config.Integrations == nil {
		return deliveryResult{code: "configuration", reconcile: job.Reconcile}
	}
	link := s.config.Integrations.CaseOrigin + evidenceHref(tenant, "case", job.CaseID)
	if job.Kind == "slack" {
		if cfg.SlackWebhookFile != job.Destination {
			return deliveryResult{code: "configuration"}
		}
		hook, err := readIntegrationSecret(cfg.SlackWebhookFile)
		if err != nil || !slackHookPattern.MatchString(hook) {
			return deliveryResult{code: "credential"}
		}
		response, failure := s.integrationPost(ctx, hook, "", map[string]any{
			"text":   "Omnitrix SLA deadline missed · " + job.Severity + " case " + job.CaseID + " · " + link,
			"mrkdwn": false, "unfurl_links": false, "unfurl_media": false,
		})
		if failure.code != "" {
			return failure
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 128))
		if err != nil || response.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
			return deliveryResult{code: "unexpected_response", retry: true}
		}
		return deliveryResult{}
	}

	jira := cfg.Jira
	if jira == nil || jira.binding() != job.Destination {
		return deliveryResult{code: "configuration", reconcile: job.Reconcile}
	}
	token, err := readIntegrationSecret(jira.TokenFile)
	if err != nil || len(token) < 10 || len(token) > 4096 || !apiTokenPattern.MatchString(token) {
		return deliveryResult{code: "credential", reconcile: job.Reconcile}
	}
	base := "https://api.atlassian.com/ex/jira/" + jira.CloudID + "/rest/api/3/"
	label := "omnitrix-" + job.ID
	if job.Reconcile {
		response, failure := s.integrationPost(ctx, base+"search/jql", token, map[string]any{
			"jql": "project = \"" + jira.ProjectKey + "\" AND labels = \"" + label + "\"", "fields": []string{"key"}, "maxResults": 2,
		})
		if failure.code != "" {
			failure.reconcile = true
			return failure
		}
		defer response.Body.Close()
		var found struct {
			Issues []struct {
				Key string `json:"key"`
			} `json:"issues"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&found); err != nil || len(found.Issues) != 1 {
			return deliveryResult{code: "awaiting_reconciliation", retry: true, reconcile: true}
		}
		return jiraResult(*jira, found.Issues[0].Key)
	}

	adf := map[string]any{"type": "doc", "version": 1, "content": []any{
		map[string]any{"type": "paragraph", "content": []any{map[string]any{
			"type": "text", "text": "Open the Omnitrix case", "marks": []any{map[string]any{
				"type": "link", "attrs": map[string]string{"href": link},
			}},
		}}},
	}}
	response, failure := s.integrationPost(ctx, base+"issue", token, map[string]any{"fields": map[string]any{
		"project": map[string]string{"key": jira.ProjectKey}, "issuetype": map[string]string{"id": jira.IssueTypeID},
		"summary": "Omnitrix " + job.Severity + " case " + job.CaseID, "labels": []string{label}, "description": adf,
	}})
	if failure.code != "" {
		failure.reconcile = failure.retry && failure.code != "rate_limited"
		return failure
	}
	defer response.Body.Close()
	var created struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&created); err != nil || response.StatusCode != http.StatusCreated {
		return deliveryResult{code: "unexpected_response", retry: true, reconcile: true}
	}
	return jiraResult(*jira, created.Key)
}

func jiraResult(jira jiraDestination, key string) deliveryResult {
	if !jiraIssueKey.MatchString(key) || !strings.HasPrefix(key, jira.ProjectKey+"-") {
		return deliveryResult{code: "unexpected_response", retry: true, reconcile: true}
	}
	return deliveryResult{key: key, issueURL: jira.Site + "/browse/" + key}
}

func (s server) integrationPost(ctx context.Context, endpoint, token string, payload any) (*http.Response, deliveryResult) {
	return s.integrationRequest(ctx, http.MethodPost, endpoint, token, payload)
}

func (s server) integrationRequest(ctx context.Context, method, endpoint, token string, payload any) (*http.Response, deliveryResult) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
	}
	if err != nil {
		return nil, deliveryResult{code: "configuration"}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, deliveryResult{code: "configuration"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.integrationHTTP.Do(req)
	if err != nil {
		// Transport errors can include the full webhook URL. Retain only the category.
		return nil, deliveryResult{code: "transport", retry: true}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, deliveryResult{}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		retry := resp.Header.Get("Retry-After")
		delay := time.Duration(0)
		if seconds, err := strconv.ParseInt(retry, 10, 32); err == nil && seconds > 0 {
			delay = time.Duration(seconds) * time.Second
		} else if date, err := http.ParseTime(retry); err == nil {
			delay = max(time.Until(date), 0)
		}
		return nil, deliveryResult{code: "rate_limited", retry: true, delay: delay}
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusConflict:
		return nil, deliveryResult{code: "provider_unavailable", retry: true}
	default:
		return nil, deliveryResult{code: "provider_rejected"}
	}
}
