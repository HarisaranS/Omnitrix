package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/cortexxdr"
	"github.com/HarisaranS/Omnitrix/internal/cortexxsoar"
	"github.com/HarisaranS/Omnitrix/internal/defender"
	"github.com/HarisaranS/Omnitrix/internal/falcon"
	"github.com/HarisaranS/Omnitrix/internal/oktalog"
	"github.com/HarisaranS/Omnitrix/internal/qradar"
	"github.com/HarisaranS/Omnitrix/internal/qradarsoar"
	"github.com/HarisaranS/Omnitrix/internal/sentinel"
	"github.com/HarisaranS/Omnitrix/internal/sentinelone"
	"github.com/HarisaranS/Omnitrix/internal/servicenowsir"
	"github.com/HarisaranS/Omnitrix/internal/splunksoar"
	"github.com/HarisaranS/Omnitrix/internal/visionone"
	"github.com/HarisaranS/Omnitrix/internal/workspaceaudit"
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type collector struct {
	Provider             string `json:"-"`
	Tenant               string `json:"tenant"`
	Source               string `json:"source"`
	Digest               string `json:"sha256"`
	StaleMinutes         int    `json:"stale_after_minutes,omitempty"`
	DefenderTenant       string `json:"defender_tenant_id,omitempty"`
	M365Tenant           string `json:"m365_tenant_id,omitempty"`
	WorkspaceCustomer    string `json:"workspace_customer_id,omitempty"`
	OktaOrg              string `json:"okta_org,omitempty"`
	SentinelWorkspace    string `json:"sentinel_workspace,omitempty"`
	FalconCID            string `json:"falcon_cid,omitempty"`
	SentinelOneAccount   string `json:"sentinelone_account_id,omitempty"`
	SentinelOneCloudSite string `json:"sentinelone_cloud_site_id,omitempty"`
	CortexXDRHost        string `json:"cortex_xdr_host,omitempty"`
	CortexXSOARHost      string `json:"cortex_xsoar_host,omitempty"`
	VisionOneAccount     string `json:"vision_one_account,omitempty"`
	VisionOneOATCustomer string `json:"vision_one_oat_customer_id,omitempty"`
	QRadarAccount        string `json:"qradar_account,omitempty"`
	QRadarSOARAccount    string `json:"qradar_soar_account,omitempty"`
	ServiceNowSIRAccount string `json:"servicenow_sir_account,omitempty"`
	SplunkSOARAccount    string `json:"splunk_soar_account,omitempty"`
}

type sourcePolicy struct {
	Provider             string
	Source               string
	StaleMinutes         int
	DefenderTenant       string
	M365Tenant           string
	WorkspaceCustomer    string
	OktaOrg              string
	SentinelWorkspace    string
	FalconCID            string
	SentinelOneAccount   string
	SentinelOneCloudSite string
	CortexXDRHost        string
	CortexXSOARHost      string
	VisionOneAccount     string
	VisionOneOATCustomer string
	QRadarAccount        string
	QRadarSOARAccount    string
	ServiceNowSIRAccount string
	SplunkSOARAccount    string
}

type membership struct {
	Subject            string   `json:"subject"`
	Tenant             string   `json:"tenant"`
	Role               string   `json:"role"`
	TenantAdmin        bool     `json:"tenant_admin,omitempty"`
	JiraTicketCreation bool     `json:"jira_ticket_creation,omitempty"`
	ComplianceExports  bool     `json:"compliance_exports,omitempty"`
	DetectionScopes    []string `json:"detection_scopes,omitempty"`
	ResponseScopes     []string `json:"response_scopes,omitempty"`
}

type delegation struct {
	Provider  string    `json:"provider"`
	Subject   string    `json:"subject"`
	Tenant    string    `json:"tenant"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
}

const (
	alertsRead      = "alerts:read"
	assetsRead      = "assets:read"
	eventsRead      = "events:read"
	casesRead       = "cases:read"
	casesWrite      = "cases:write"
	tenantSetup     = "tenant:setup"
	caseCoordinate  = "cases:coordinate"
	caseJira        = "cases:jira"
	responseRequest = "response:request"
	responseReview  = "response:review"
	detectionRead   = "rules:read"
	detectionAuthor = "rules:author"
	detectionReview = "rules:review"
	operationsRead  = "operations:read"
	complianceRead  = "compliance:read"
)

type configuration struct {
	AlertTargetSeconds   int             `json:"alert_target_seconds,omitempty"`
	SAML                 []samlWorkspace `json:"saml,omitempty"`
	SCIM                 []scimWorkspace `json:"scim,omitempty"`
	scimWorkspaces       map[string]scimWorkspace
	DashboardTeams       []dashboardTeam `json:"dashboard_teams,omitempty"`
	dashboardMemberships map[string]map[string][]string
	Integrations         *caseIntegrationConfig `json:"case_integrations,omitempty"`
	caseIntegrations     map[string]caseIntegration
	jiraSubjects         map[string]map[string]bool
	CaseSLAs             []caseSLAPolicy `json:"case_slas,omitempty"`
	casePolicies         map[string]caseSLAPolicy
	caseAnalysts         map[string][]string
	Tenants              []string       `json:"tenants"`
	Collectors           []collector    `json:"collectors"`
	Memberships          []membership   `json:"memberships"`
	Entities             []entityConfig `json:"entities,omitempty"`
	entities             map[string]map[entityAlias]entityConfig
	Delegations          []delegation `json:"delegations,omitempty"`
	delegated            map[string]map[string]delegation
	byDigest             map[[sha256.Size]byte]collector
	sources              map[string][]sourcePolicy
	bySubject            map[string]map[string]string
	setupAdmins          map[string]map[string]bool
	responseScopes       map[string]map[string][]string
	detectionScopes      map[string]map[string][]string
	compliance           map[string]map[string]bool
}

func decodeStrict(r io.Reader, dst any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected exactly one JSON value")
	}
	return nil
}

func loadConfig(path string) (configuration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return configuration{}, err
	}
	return parseConfig(data)
}

func parseConfig(data []byte) (configuration, error) {
	var cfg configuration
	if err := decodeStrict(bytes.NewReader(data), &cfg); err != nil {
		return cfg, err
	}
	if cfg.AlertTargetSeconds < 0 || cfg.AlertTargetSeconds > 86400 {
		return cfg, errors.New("alert_target_seconds must be between 1 and 86400, or zero for the default")
	}
	if len(cfg.Tenants) == 0 {
		return cfg, errors.New("at least one tenant is required")
	}
	tenants := map[string]bool{}
	for _, tenant := range cfg.Tenants {
		if !identifier.MatchString(tenant) || tenants[tenant] {
			return cfg, errors.New("invalid or duplicate tenant")
		}
		tenants[tenant] = true
	}
	if err := cfg.indexCaseIntegrations(tenants); err != nil {
		return cfg, err
	}
	cfg.byDigest = make(map[[sha256.Size]byte]collector)
	policies := map[string]map[string]int{}
	bindings := map[[2]string]sourcePolicy{}
	for _, entry := range cfg.Collectors {
		digest, err := hex.DecodeString(entry.Digest)
		if err != nil || len(digest) != sha256.Size || !tenants[entry.Tenant] || (!identifier.MatchString(entry.Source) || entry.Source == setupTestSource) {
			return cfg, errors.New("invalid collector configuration")
		}
		key := [sha256.Size]byte(digest)
		if _, exists := cfg.byDigest[key]; exists {
			return cfg, errors.New("duplicate collector credential")
		}
		if entry.DefenderTenant != "" && !defender.TenantID.MatchString(entry.DefenderTenant) {
			return cfg, errors.New("invalid Microsoft tenant ID for collector")
		}
		entry.DefenderTenant = strings.ToLower(entry.DefenderTenant)
		if entry.M365Tenant != "" && (!defender.TenantID.MatchString(entry.M365Tenant) || entry.DefenderTenant != "") {
			return cfg, errors.New("Microsoft 365 collectors require a single valid Microsoft tenant binding")
		}
		entry.M365Tenant = strings.ToLower(entry.M365Tenant)
		if entry.WorkspaceCustomer != "" && (!workspaceaudit.CustomerID.MatchString(entry.WorkspaceCustomer) ||
			entry.DefenderTenant != "" || entry.M365Tenant != "") {
			return cfg, errors.New("Google Workspace collectors require a single explicit customer binding")
		}
		if entry.OktaOrg != "" && (!oktalog.ValidOrg(entry.OktaOrg) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "") {
			return cfg, errors.New("Okta collectors require a single valid org hostname binding")
		}
		if entry.SentinelWorkspace != "" && (!sentinel.ValidWorkspace(entry.SentinelWorkspace) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "") {
			return cfg, errors.New("Sentinel collectors require a single valid Azure workspace resource binding")
		}
		entry.SentinelWorkspace = strings.ToLower(entry.SentinelWorkspace)
		if entry.FalconCID != "" && (!falcon.CID.MatchString(entry.FalconCID) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" || entry.SentinelWorkspace != "") {
			return cfg, errors.New("Falcon collectors require a single valid customer ID binding")
		}
		if entry.SentinelOneAccount != "" && (!sentinelone.ID.MatchString(entry.SentinelOneAccount) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" || entry.SentinelWorkspace != "" || entry.FalconCID != "") {
			return cfg, errors.New("SentinelOne collectors require a single valid account ID binding")
		}
		if entry.CortexXDRHost != "" && (!cortexxdr.ValidHost(entry.CortexXDRHost) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" || entry.SentinelWorkspace != "" ||
			entry.FalconCID != "" || entry.SentinelOneAccount != "") {
			return cfg, errors.New("Cortex XDR collectors require a single valid API hostname binding")
		}
		if entry.VisionOneAccount != "" && (!visionone.ValidAccount(entry.VisionOneAccount) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" || entry.SentinelWorkspace != "" ||
			entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "") {
			return cfg, errors.New("Vision One collectors require a single valid regional business binding")
		}
		if entry.QRadarAccount != "" {
			_, _, ok := qradar.Scope(entry.QRadarAccount)
			if !ok || entry.DefenderTenant != "" || entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" ||
				entry.SentinelWorkspace != "" || entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "" || entry.VisionOneAccount != "" {
				return cfg, errors.New("QRadar collectors require a single valid console and domain binding")
			}
		}
		if entry.SentinelOneCloudSite != "" && (entry.SentinelOneAccount == "" || !sentinelone.ID.MatchString(entry.SentinelOneCloudSite)) {
			return cfg, errors.New("SentinelOne Cloud Detection collectors require an account and site binding")
		}
		if entry.VisionOneOATCustomer != "" && (entry.VisionOneAccount == "" || !visionone.ValidCustomerID(entry.VisionOneOATCustomer)) {
			return cfg, errors.New("Vision One OAT collectors require a regional business and customer ID binding")
		}
		if entry.CortexXSOARHost != "" && (!cortexxsoar.ValidHost(entry.CortexXSOARHost) || entry.DefenderTenant != "" ||
			entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" || entry.SentinelWorkspace != "" ||
			entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "" || entry.VisionOneAccount != "" || entry.QRadarAccount != "") {
			return cfg, errors.New("Cortex XSOAR collectors require a single valid API hostname binding")
		}
		if entry.SplunkSOARAccount != "" {
			_, _, ok := splunksoar.Scope(entry.SplunkSOARAccount)
			if !ok || entry.DefenderTenant != "" || entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" ||
				entry.SentinelWorkspace != "" || entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "" ||
				entry.VisionOneAccount != "" || entry.QRadarAccount != "" || entry.CortexXSOARHost != "" {
				return cfg, errors.New("Splunk SOAR collectors require a single valid origin and tenant binding")
			}
		}
		if entry.QRadarSOARAccount != "" {
			_, _, ok := qradarsoar.Scope(entry.QRadarSOARAccount)
			if !ok || entry.DefenderTenant != "" || entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" ||
				entry.SentinelWorkspace != "" || entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "" ||
				entry.VisionOneAccount != "" || entry.QRadarAccount != "" || entry.CortexXSOARHost != "" || entry.SplunkSOARAccount != "" {
				return cfg, errors.New("QRadar SOAR collectors require a single valid origin and organization binding")
			}
		}
		if entry.ServiceNowSIRAccount != "" {
			_, _, ok := servicenowsir.Scope(entry.ServiceNowSIRAccount)
			if !ok || entry.DefenderTenant != "" || entry.M365Tenant != "" || entry.WorkspaceCustomer != "" || entry.OktaOrg != "" ||
				entry.SentinelWorkspace != "" || entry.FalconCID != "" || entry.SentinelOneAccount != "" || entry.CortexXDRHost != "" ||
				entry.VisionOneAccount != "" || entry.QRadarAccount != "" || entry.CortexXSOARHost != "" || entry.SplunkSOARAccount != "" ||
				entry.QRadarSOARAccount != "" {
				return cfg, errors.New("ServiceNow SIR collectors require a single valid instance and domain binding")
			}
		}
		sourceKey := [2]string{entry.Tenant, entry.Source}
		binding := sourcePolicy{DefenderTenant: entry.DefenderTenant, M365Tenant: entry.M365Tenant,
			WorkspaceCustomer: entry.WorkspaceCustomer, OktaOrg: entry.OktaOrg, SentinelWorkspace: entry.SentinelWorkspace,
			FalconCID: entry.FalconCID, SentinelOneAccount: entry.SentinelOneAccount, SentinelOneCloudSite: entry.SentinelOneCloudSite, CortexXDRHost: entry.CortexXDRHost, CortexXSOARHost: entry.CortexXSOARHost,
			VisionOneAccount: entry.VisionOneAccount, VisionOneOATCustomer: entry.VisionOneOATCustomer, QRadarAccount: entry.QRadarAccount, QRadarSOARAccount: entry.QRadarSOARAccount, ServiceNowSIRAccount: entry.ServiceNowSIRAccount, SplunkSOARAccount: entry.SplunkSOARAccount}
		if previous, exists := bindings[sourceKey]; exists && previous != binding {
			return cfg, errors.New("collector credentials for the same source must share their provider tenant binding")
		}
		bindings[sourceKey] = binding
		if entry.StaleMinutes < 0 || entry.StaleMinutes > 10080 {
			return cfg, errors.New("collector threshold must be between 1 and 10080 minutes, or omitted")
		}
		if entry.StaleMinutes == 0 {
			entry.StaleMinutes = 60
		}
		if policies[entry.Tenant] == nil {
			policies[entry.Tenant] = map[string]int{}
		}
		if previous, exists := policies[entry.Tenant][entry.Source]; exists && previous != entry.StaleMinutes {
			return cfg, errors.New("collector credentials for the same source must share the freshness threshold")
		}
		policies[entry.Tenant][entry.Source] = entry.StaleMinutes
		cfg.byDigest[key] = entry
	}
	cfg.sources = make(map[string][]sourcePolicy)
	for tenant, sources := range policies {
		for _, source := range slices.Sorted(maps.Keys(sources)) {
			policy := bindings[[2]string{tenant, source}]
			policy.Source, policy.StaleMinutes = source, sources[source]
			cfg.sources[tenant] = append(cfg.sources[tenant], policy)
		}
	}
	if err := cfg.indexEntities(); err != nil {
		return cfg, err
	}
	cfg.bySubject = make(map[string]map[string]string)
	cfg.setupAdmins = make(map[string]map[string]bool)
	cfg.responseScopes = make(map[string]map[string][]string)
	cfg.detectionScopes = make(map[string]map[string][]string)
	cfg.compliance = make(map[string]map[string]bool)
	cfg.jiraSubjects = make(map[string]map[string]bool)
	for _, entry := range cfg.Memberships {
		if !validSubject(entry.Subject) || !tenants[entry.Tenant] || (entry.Role != "analyst" && entry.Role != "viewer") {
			return cfg, errors.New("invalid membership")
		}
		if cfg.bySubject[entry.Subject] == nil {
			cfg.bySubject[entry.Subject] = map[string]string{}
		}
		if _, exists := cfg.bySubject[entry.Subject][entry.Tenant]; exists {
			return cfg, fmt.Errorf("duplicate membership for tenant %q", entry.Tenant)
		}
		cfg.bySubject[entry.Subject][entry.Tenant] = entry.Role
		if entry.TenantAdmin {
			if entry.Role != "analyst" {
				return cfg, errors.New("tenant setup requires a direct analyst membership")
			}
			if cfg.setupAdmins[entry.Tenant] == nil {
				cfg.setupAdmins[entry.Tenant] = map[string]bool{}
			}
			cfg.setupAdmins[entry.Tenant][entry.Subject] = true
		}
		if entry.JiraTicketCreation {
			if entry.Role != "analyst" {
				return cfg, errors.New("Jira ticket creation requires a direct analyst membership")
			}
			if cfg.jiraSubjects[entry.Subject] == nil {
				cfg.jiraSubjects[entry.Subject] = make(map[string]bool)
			}
			cfg.jiraSubjects[entry.Subject][entry.Tenant] = true
		}
		if entry.ComplianceExports {
			if cfg.compliance[entry.Subject] == nil {
				cfg.compliance[entry.Subject] = map[string]bool{}
			}
			cfg.compliance[entry.Subject][entry.Tenant] = true
		}
		if len(entry.DetectionScopes) > 0 {
			seen := map[string]bool{}
			for _, scope := range entry.DetectionScopes {
				if entry.Role != "analyst" || (scope != detectionAuthor && scope != detectionReview) || seen[scope] {
					return cfg, errors.New("invalid detection permission on direct membership")
				}
				seen[scope] = true
			}
			if cfg.detectionScopes[entry.Subject] == nil {
				cfg.detectionScopes[entry.Subject] = map[string][]string{}
			}
			cfg.detectionScopes[entry.Subject][entry.Tenant] = append([]string{detectionRead}, entry.DetectionScopes...)
		}
		if len(entry.ResponseScopes) > 0 {
			seen := map[string]bool{}
			for _, scope := range entry.ResponseScopes {
				if entry.Role != "analyst" || (scope != responseRequest && scope != responseReview) || seen[scope] {
					return cfg, errors.New("invalid response permission on direct membership")
				}
				seen[scope] = true
			}
			if cfg.responseScopes[entry.Subject] == nil {
				cfg.responseScopes[entry.Subject] = map[string][]string{}
			}
			cfg.responseScopes[entry.Subject][entry.Tenant] = entry.ResponseScopes
		}
	}
	if err := cfg.indexCasePolicies(tenants); err != nil {
		return cfg, err
	}
	cfg.delegated = make(map[string]map[string]delegation)
	for _, grant := range cfg.Delegations {
		if !identifier.MatchString(grant.Provider) || strings.Contains(grant.Provider, ":") ||
			!validSubject(grant.Subject) || !tenants[grant.Tenant] || grant.ExpiresAt.IsZero() ||
			len(grant.Scopes) == 0 || len(grant.Scopes) > 4 || cfg.bySubject[grant.Subject][grant.Tenant] != "" {
			return cfg, errors.New("invalid delegation or overlap with direct membership")
		}
		if cfg.delegated[grant.Subject] == nil {
			cfg.delegated[grant.Subject] = make(map[string]delegation)
		}
		if _, exists := cfg.delegated[grant.Subject][grant.Tenant]; exists {
			return cfg, errors.New("duplicate tenant delegation")
		}
		scopes := map[string]bool{}
		for _, scope := range grant.Scopes {
			switch scope {
			case alertsRead, eventsRead, casesRead, casesWrite:
			default:
				return cfg, errors.New("unknown delegation permission")
			}
			if scopes[scope] {
				return cfg, errors.New("duplicate delegation permission")
			}
			scopes[scope] = true
		}
		if scopes[casesWrite] && !scopes[casesRead] {
			return cfg, errors.New("delegated case writes require case reads")
		}
		cfg.delegated[grant.Subject][grant.Tenant] = grant
	}
	if err := cfg.indexSCIM(tenants); err != nil {
		return cfg, err
	}
	if err := cfg.validateSAML(); err != nil {
		return cfg, err
	}
	if err := cfg.indexDashboardTeams(); err != nil {
		return cfg, err
	}
	sort.Strings(cfg.Tenants)
	return cfg, nil
}

func validSubject(subject string) bool {
	return subject != "" && len(subject) <= 255 && !strings.ContainsFunc(subject, unicode.IsControl)
}

func directRoleScopes(role string) []string {
	scopes := []string{alertsRead, eventsRead, casesRead, assetsRead}
	if role == "analyst" {
		scopes = append(scopes, casesWrite, operationsRead, caseCoordinate)
	}
	return scopes
}

func (cfg configuration) access(subject, tenant string, now time.Time) session {
	p := session{Subject: subject, Tenant: tenant, Role: cfg.bySubject[subject][tenant]}
	if p.Role != "" {
		p.Scopes = directRoleScopes(p.Role)
		p.DashboardTeams = cfg.dashboardMemberships[subject][tenant]
		if cfg.setupAdmins[tenant][subject] {
			p.Scopes = append(p.Scopes, tenantSetup)
		}
		p.Scopes = append(p.Scopes, cfg.responseScopes[subject][tenant]...)
		p.Scopes = append(p.Scopes, cfg.detectionScopes[subject][tenant]...)
		if cfg.jiraSubjects[subject][tenant] {
			p.Scopes = append(p.Scopes, caseJira)
		}
		if cfg.compliance[subject][tenant] {
			p.Scopes = append(p.Scopes, complianceRead)
		}
		return p
	}
	grant, exists := cfg.delegated[subject][tenant]
	if exists && now.Before(grant.ExpiresAt) {
		p.Role, p.Provider, p.Scopes = "delegated", grant.Provider, grant.Scopes
	}
	return p
}
