package main

import (
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
)

type jiraDestination struct {
	Site        string `json:"site"`
	CloudID     string `json:"cloud_id"`
	ProjectKey  string `json:"project_key"`
	IssueTypeID string `json:"issue_type_id"`
	TokenFile   string `json:"token_file"`
}

type caseIntegration struct {
	Tenant           string           `json:"tenant"`
	SlackWebhookFile string           `json:"slack_webhook_file,omitempty"`
	Jira             *jiraDestination `json:"jira,omitempty"`
}

var (
	jiraSitePattern    = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]*\.atlassian\.net$`)
	jiraProjectPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,19}$`)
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
		cfg.caseIntegrations[entry.Tenant] = entry
	}
	return nil
}

func (j jiraDestination) binding() string {
	return j.Site + "/" + j.CloudID + "/" + j.ProjectKey + "/" + j.IssueTypeID
}
