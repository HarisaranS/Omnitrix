package main

import (
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
)

type jiraDestination struct {
	Site        string          `json:"site"`
	CloudID     string          `json:"cloud_id"`
	ProjectKey  string          `json:"project_key"`
	IssueTypeID string          `json:"issue_type_id"`
	TokenFile   string          `json:"token_file"`
	Sync        *jiraSyncConfig `json:"sync,omitempty"`
}

type caseIntegration struct {
	Tenant           string           `json:"tenant"`
	SlackWebhookFile string           `json:"slack_webhook_file,omitempty"`
	Jira             *jiraDestination `json:"jira,omitempty"`
}

var (
	jiraSitePattern    = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]*\.atlassian\.net$`)
	jiraProjectPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,19}$`)
	jiraAccountPattern = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,128}$`)
	jiraIssueType      = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

type caseIntegrationConfig struct {
	CaseOrigin string            `json:"case_origin"`
	Tenants    []caseIntegration `json:"tenants"`
}

func (cfg *configuration) indexCaseIntegrations(tenants map[string]bool) error {
	cfg.caseIntegrations = make(map[string]caseIntegration)
	integrations := cfg.Integrations
	if integrations == nil {
		return nil
	}
	origin, err := url.Parse(integrations.CaseOrigin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.String() != integrations.CaseOrigin {
		return errors.New("case integrations require a canonical HTTPS case origin")
	}
	for _, entry := range integrations.Tenants {
		jira := entry.Jira
		if !tenants[entry.Tenant] || cfg.caseIntegrations[entry.Tenant].Tenant != "" ||
			(entry.SlackWebhookFile == "" && jira == nil) ||
			(entry.SlackWebhookFile != "" && !filepath.IsAbs(entry.SlackWebhookFile)) ||
			(jira != nil && (!jiraSitePattern.MatchString(jira.Site) || !uuidPattern.MatchString(jira.CloudID) ||
				!jiraProjectPattern.MatchString(jira.ProjectKey) || !jiraIssueType.MatchString(jira.IssueTypeID) || !filepath.IsAbs(jira.TokenFile))) {
			return errors.New("invalid or duplicate tenant case integration")
		}
		if jira != nil && jira.Sync != nil && !jira.Sync.valid() {
			return errors.New("Jira sync requires a service account ID and distinct Jira status IDs for all case dispositions")
		}
		cfg.caseIntegrations[entry.Tenant] = entry
	}
	return nil
}

func (j jiraDestination) binding() string {
	return j.Site + "/" + j.CloudID + "/" + j.ProjectKey + "/" + j.IssueTypeID
}

type jiraSyncConfig struct {
	AccountID string            `json:"account_id"`
	StatusIDs map[string]string `json:"status_ids"`
}

func (cfg jiraSyncConfig) valid() bool {
	if !jiraAccountPattern.MatchString(cfg.AccountID) || len(cfg.StatusIDs) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, state := range []string{"open", "investigating", "confirmed", "benign"} {
		id := cfg.StatusIDs[state]
		if !jiraIssueType.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
