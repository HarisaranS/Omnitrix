package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/HarisaranS/Omnitrix/internal/cef"
	"github.com/HarisaranS/Omnitrix/internal/cortexxdr"
	"github.com/HarisaranS/Omnitrix/internal/cortexxsoar"
	"github.com/HarisaranS/Omnitrix/internal/defender"
	"github.com/HarisaranS/Omnitrix/internal/dnslog"
	"github.com/HarisaranS/Omnitrix/internal/emailgateway"
	"github.com/HarisaranS/Omnitrix/internal/falcon"
	"github.com/HarisaranS/Omnitrix/internal/firewall"
	"github.com/HarisaranS/Omnitrix/internal/oktalog"
	"github.com/HarisaranS/Omnitrix/internal/qradar"
	"github.com/HarisaranS/Omnitrix/internal/qradarsoar"
	"github.com/HarisaranS/Omnitrix/internal/sentinel"
	"github.com/HarisaranS/Omnitrix/internal/sentinelone"
	"github.com/HarisaranS/Omnitrix/internal/servicenowsir"
	"github.com/HarisaranS/Omnitrix/internal/splunksoar"
	"github.com/HarisaranS/Omnitrix/internal/visionone"
	"github.com/HarisaranS/Omnitrix/internal/workspaceaudit"

	"gopkg.in/yaml.v3"
)

type normalizedEvent struct {
	ServiceNowSIR     *servicenowsir.Evidence    `json:"servicenow_sir_incident,omitempty"`
	QRadarSOAR        *qradarsoar.Evidence       `json:"qradar_soar_incident,omitempty"`
	SplunkSOAR        *splunksoar.Evidence       `json:"splunk_soar_container,omitempty"`
	CortexXSOAR       *cortexxsoar.Evidence      `json:"cortex_xsoar_incident,omitempty"`
	VisionOneOAT      *visionone.OATEvidence     `json:"vision_one_oat,omitempty"`
	SentinelOneCloud  *sentinelone.CloudEvidence `json:"sentinelone_cloud_alert,omitempty"`
	SentinelAlert     *sentinel.AlertEvidence    `json:"sentinel_alert,omitempty"`
	QRadar            *qradar.Evidence           `json:"qradar_offense,omitempty"`
	VisionOne         *visionone.Evidence        `json:"vision_one_alert,omitempty"`
	CortexXDR         *cortexxdr.Evidence        `json:"cortex_xdr_issue,omitempty"`
	SentinelOne       *sentinelone.Evidence      `json:"sentinelone_threat,omitempty"`
	Falcon            *falcon.Evidence           `json:"falcon_alert,omitempty"`
	Sentinel          *sentinel.Evidence         `json:"sentinel_incident,omitempty"`
	CEF               *cef.Evidence              `json:"cef,omitempty"`
	OktaOrg           string                     `json:"okta_org,omitempty"`
	WorkspaceCustomer string                     `json:"workspace_customer_id,omitempty"`
	M365Tenant        string                     `json:"m365_tenant_id,omitempty"`
	SchemaVersion     string                     `json:"schema_version"`
	Time              int64                      `json:"time"`
	ClassUID          int                        `json:"class_uid"`
	ActivityID        *int                       `json:"activity_id"`
	StatusID          *int                       `json:"status_id"`
	Actor             string                     `json:"actor,omitempty"`
	Message           string                     `json:"message,omitempty"`
	Endpoint          *defender.Evidence         `json:"endpoint,omitempty"`
	Firewall          *firewall.Evidence         `json:"firewall,omitempty"`
	DNS               *dnslog.Evidence           `json:"dns,omitempty"`
	EmailGateway      *emailgateway.Evidence     `json:"email_gateway,omitempty"`
}

func (event normalizedEvent) valid() bool {
	findings := 0
	for _, present := range []bool{event.Endpoint != nil, event.Sentinel != nil, event.Falcon != nil, event.SentinelOne != nil, event.CortexXDR != nil, event.VisionOne != nil, event.QRadar != nil, event.SentinelAlert != nil, event.SentinelOneCloud != nil, event.VisionOneOAT != nil, event.CortexXSOAR != nil, event.SplunkSOAR != nil, event.QRadarSOAR != nil, event.ServiceNowSIR != nil} {
		if present {
			findings++
		}
	}
	if findings > 1 || (event.ClassUID == defender.FindingClass) != (findings == 1) || (event.Endpoint != nil && !event.Endpoint.Valid()) {
		return false
	}
	if event.QRadar != nil && (!event.QRadar.Valid() || event.Time != event.QRadar.Updated ||
		event.ActivityID == nil || *event.ActivityID != event.QRadar.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.VisionOneOAT != nil && (!event.VisionOneOAT.Valid() || event.Time != event.VisionOneOAT.Detected.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != 1 || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.VisionOne != nil && (!event.VisionOne.Valid() || event.Time != event.VisionOne.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.VisionOne.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.ServiceNowSIR != nil && (!event.ServiceNowSIR.Valid() || event.Time != event.ServiceNowSIR.Updated ||
		event.ActivityID == nil || *event.ActivityID != event.ServiceNowSIR.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.QRadarSOAR != nil && (!event.QRadarSOAR.Valid() || event.Time != event.QRadarSOAR.Updated ||
		event.ActivityID == nil || *event.ActivityID != event.QRadarSOAR.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.SplunkSOAR != nil && (!event.SplunkSOAR.Valid() || event.Time != event.SplunkSOAR.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.SplunkSOAR.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.CortexXSOAR != nil && (!event.CortexXSOAR.Valid() || event.Time != event.CortexXSOAR.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.CortexXSOAR.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.CortexXDR != nil && (!event.CortexXDR.Valid() || event.Time != event.CortexXDR.Updated ||
		event.ActivityID == nil || *event.ActivityID != event.CortexXDR.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.SentinelOneCloud != nil && (!event.SentinelOneCloud.Valid() || event.Time != event.SentinelOneCloud.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.SentinelOneCloud.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.SentinelOne != nil && (!event.SentinelOne.Valid() || event.Time != event.SentinelOne.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.SentinelOne.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.Falcon != nil && (!event.Falcon.Valid() || event.Time != event.Falcon.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.Falcon.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.SentinelAlert != nil && (!event.SentinelAlert.Valid() || event.Time != event.SentinelAlert.Generated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != 1 || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.Sentinel != nil && (!event.Sentinel.Valid() || event.Time != event.Sentinel.Updated.UnixMilli() ||
		event.ActivityID == nil || *event.ActivityID != event.Sentinel.Activity() || event.StatusID == nil || *event.StatusID != 0) {
		return false
	}
	if event.Firewall != nil && (!event.Firewall.Valid() || event.ClassUID != firewall.NetworkClass ||
		event.ActivityID == nil || *event.ActivityID != firewall.TrafficActivity ||
		event.StatusID == nil || *event.StatusID != event.Firewall.Status()) {
		return false
	}
	if event.DNS != nil && (!event.DNS.Valid() || event.ClassUID != dnslog.DNSClass ||
		event.ActivityID == nil || *event.ActivityID != dnslog.QueryActivity ||
		event.StatusID == nil || *event.StatusID != dnslog.BlockedStatus) {
		return false
	}
	if event.EmailGateway != nil && (!event.EmailGateway.Valid() || event.ClassUID != emailgateway.EmailClass ||
		event.ActivityID == nil || *event.ActivityID != emailgateway.ScanActivity ||
		event.StatusID == nil || *event.StatusID != emailgateway.BlockedStatus) {
		return false
	}
	if event.M365Tenant != "" && !defender.TenantID.MatchString(event.M365Tenant) {
		return false
	}
	if event.WorkspaceCustomer != "" && !workspaceaudit.CustomerID.MatchString(event.WorkspaceCustomer) {
		return false
	}
	if event.OktaOrg != "" && !oktalog.ValidOrg(event.OktaOrg) {
		return false
	}
	if event.CEF != nil && (!event.CEF.Valid() || event.ClassUID != cef.EventClass) {
		return false
	}
	return event.SchemaVersion == "1.3.0" &&
		event.Time > 0 && event.Time <= 253402300799999 &&
		event.ClassUID > 0 && event.ActivityID != nil && *event.ActivityID >= 0 &&
		event.StatusID != nil && *event.StatusID >= 0 &&
		len(event.Actor) <= 256 && len(event.Message) <= 4096 &&
		!strings.ContainsRune(event.Actor, 0) && !strings.ContainsRune(event.Message, 0)
}

type selectionValue int

func (value *selectionValue) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int" {
		return errors.New("selection values must be integers")
	}
	var number int
	if err := node.Decode(&number); err != nil {
		return err
	}
	*value = selectionValue(number)
	return nil
}

type rule struct {
	ID                 string   `yaml:"id"`
	Title              string   `yaml:"title"`
	Level              string   `yaml:"level"`
	AttackTechniques   []string `yaml:"attack_techniques,omitempty"`
	Version            int      `yaml:"-"`
	managed            bool
	eventSource        string
	suppressionMinutes int
	sequence           *managedSequence
	Source             struct {
		Category string `yaml:"category"`
	} `yaml:"logsource"`
	Detection struct {
		Condition string                     `yaml:"condition"`
		Selection map[string]*selectionValue `yaml:"selection"`
	} `yaml:"detection"`
}

func parseRule(data []byte, version int) (rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var parsed rule
	if err := decoder.Decode(&parsed); err != nil {
		return parsed, err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return parsed, errors.New("expected exactly one rule document")
	}
	if !uuidPattern.MatchString(parsed.ID) || (parsed.ID == iocRuleID || parsed.ID == signinSequenceRuleID) || strings.TrimSpace(parsed.Title) == "" || len(parsed.Title) > 200 ||
		strings.ContainsRune(parsed.Title, 0) || version < 1 || version > 2147483647 ||
		(parsed.Source.Category != "authentication" && parsed.Source.Category != "endpoint_alert" &&
			parsed.Source.Category != "firewall_traffic" && parsed.Source.Category != "dns_policy" && parsed.Source.Category != "email_gateway" && parsed.Source.Category != "sentinel_incident" && parsed.Source.Category != "sentinel_alert" && parsed.Source.Category != "falcon_alert" && parsed.Source.Category != "sentinelone_threat" && parsed.Source.Category != "sentinelone_cloud_alert" && parsed.Source.Category != "cortex_xdr_issue" && parsed.Source.Category != "cortex_xsoar_incident" && parsed.Source.Category != "splunk_soar_container" && parsed.Source.Category != "qradar_soar_incident" && parsed.Source.Category != "servicenow_sir_incident" && parsed.Source.Category != "vision_one_alert" && parsed.Source.Category != "vision_one_oat" && parsed.Source.Category != "qradar_offense") || parsed.Detection.Condition != "selection" || len(parsed.Detection.Selection) == 0 {
		return parsed, errors.New("invalid or unsupported rule metadata, logsource or condition")
	}
	switch parsed.Level {
	case "low", "medium", "high", "critical":
	default:
		return parsed, errors.New("unsupported severity")
	}
	expectedClass := 3002
	switch parsed.Source.Category {
	case "endpoint_alert", "sentinel_incident", "sentinel_alert", "falcon_alert", "sentinelone_threat", "sentinelone_cloud_alert", "cortex_xdr_issue", "cortex_xsoar_incident", "splunk_soar_container", "qradar_soar_incident", "servicenow_sir_incident", "vision_one_alert", "vision_one_oat", "qradar_offense":
		expectedClass = defender.FindingClass
	case "firewall_traffic":
		expectedClass = firewall.NetworkClass
	case "dns_policy":
		expectedClass = dnslog.DNSClass
	case "email_gateway":
		expectedClass = emailgateway.EmailClass
	}
	for field, value := range parsed.Detection.Selection {
		switch field {
		case "class_uid", "activity_id", "status_id":
			if value == nil || *value < 0 || (field == "class_uid" && int(*value) != expectedClass) {
				return parsed, fmt.Errorf("invalid selection value for %q", field)
			}
		default:
			return parsed, fmt.Errorf("unsupported selection field %q", field)
		}
	}
	if !validAttackTechniques(parsed.AttackTechniques) {
		return parsed, errors.New("expected up to 16 unique Enterprise ATT&CK technique IDs")
	}
	parsed.Version = version
	return parsed, nil
}

func loadRules(dir string) ([]rule, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, errors.New("no detection rules found")
	}
	var rules []rule
	seen := map[string]bool{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		versionFile, err := os.ReadFile(strings.TrimSuffix(path, ".yml") + ".version")
		if err != nil {
			return nil, err
		}
		version, err := strconv.Atoi(strings.TrimSpace(string(versionFile)))
		if err != nil {
			return nil, fmt.Errorf("%s: invalid rule version", path)
		}
		rule, err := parseRule(data, version)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if seen[rule.ID] {
			return nil, fmt.Errorf("%s: duplicate rule ID", path)
		}
		seen[rule.ID] = true
		rules = append(rules, rule)
	}
	return rules, nil
}

func (rule rule) matches(event normalizedEvent) bool {
	if event.ActivityID == nil || event.StatusID == nil {
		return false
	}
	if !rule.managed {
		switch rule.Source.Category {
		case "endpoint_alert":
			if event.Endpoint == nil {
				return false
			}
		case "qradar_offense":
			if event.QRadar == nil {
				return false
			}
		case "vision_one_oat":
			if event.VisionOneOAT == nil {
				return false
			}
		case "vision_one_alert":
			if event.VisionOne == nil {
				return false
			}
		case "servicenow_sir_incident":
			if event.ServiceNowSIR == nil {
				return false
			}
		case "qradar_soar_incident":
			if event.QRadarSOAR == nil {
				return false
			}
		case "splunk_soar_container":
			if event.SplunkSOAR == nil {
				return false
			}
		case "cortex_xsoar_incident":
			if event.CortexXSOAR == nil {
				return false
			}
		case "cortex_xdr_issue":
			if event.CortexXDR == nil {
				return false
			}
		case "sentinelone_cloud_alert":
			if event.SentinelOneCloud == nil {
				return false
			}
		case "sentinelone_threat":
			if event.SentinelOne == nil {
				return false
			}
		case "falcon_alert":
			if event.Falcon == nil {
				return false
			}
		case "sentinel_alert":
			if event.SentinelAlert == nil {
				return false
			}
		case "sentinel_incident":
			if event.Sentinel == nil {
				return false
			}
		case "firewall_traffic":
			if event.Firewall == nil {
				return false
			}
		case "dns_policy":
			if event.DNS == nil {
				return false
			}
		case "email_gateway":
			if event.EmailGateway == nil {
				return false
			}
		default:
			if event.ClassUID != 3002 {
				return false
			}
		}
	}
	for field, value := range rule.Detection.Selection {
		var actual int
		switch field {
		case "class_uid":
			actual = event.ClassUID
		case "activity_id":
			actual = *event.ActivityID
		case "status_id":
			actual = *event.StatusID
		}
		if actual != int(*value) {
			return false
		}
	}
	return true
}
