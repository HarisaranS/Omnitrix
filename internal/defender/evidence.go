package defender

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ServiceSource = "microsoftDefenderForEndpoint"
	FindingClass  = 2004
	evidenceLimit = 12
)

var (
	TenantID   = regexp.MustCompile(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
	sha256Text = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

type Evidence struct {
	AlertID    string    `json:"alert_id"`
	TenantID   string    `json:"provider_tenant_id"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Status     string    `json:"status,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
	Devices    []Device  `json:"devices,omitempty"`
	Files      []File    `json:"files,omitempty"`
}

type Device struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	Platform string `json:"platform,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
}

type File struct {
	Name     string `json:"name,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
}

func validText(v string, max int) bool {
	return len(v) <= max && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
}

func (e Evidence) Valid() bool {
	if strings.TrimSpace(e.AlertID) == "" || !validText(e.AlertID, 256) || !TenantID.MatchString(e.TenantID) ||
		strings.TrimSpace(e.Title) == "" || !validText(e.Title, 200) || !validText(e.Status, 64) || !validText(e.IncidentID, 128) ||
		e.UpdatedAt.IsZero() || len(e.Devices) > evidenceLimit || len(e.Files) > evidenceLimit {
		return false
	}
	switch e.Severity {
	case "low", "medium", "high":
	default:
		return false
	}
	for _, d := range e.Devices {
		if (d.ID == "" && d.Name == "") || !validText(d.ID, 128) || !validText(d.Name, 128) || !validText(d.Platform, 64) || !validText(d.Verdict, 64) {
			return false
		}
	}
	for _, f := range e.Files {
		if (f.Name == "" && f.SHA256 == "") || !validText(f.Name, 128) || !validText(f.DeviceID, 128) || !validText(f.Verdict, 64) ||
			(f.SHA256 != "" && !sha256Text.MatchString(f.SHA256)) {
			return false
		}
	}
	return true
}

type graphAlert struct {
	ID            string
	TenantID      string `json:"tenantId"`
	ServiceSource string
	Title         string
	Severity      string
	Status        string
	IncidentID    string    `json:"incidentId"`
	Created       time.Time `json:"createdDateTime"`
	Updated       time.Time `json:"lastUpdateDateTime"`
	Evidence      []struct {
		Type          string `json:"@odata.type"`
		MDEDeviceID   string `json:"mdeDeviceId"`
		DeviceDNSName string `json:"deviceDnsName"`
		OSPlatform    string `json:"osPlatform"`
		Verdict       string
		FileDetails   struct{ FileName, SHA256 string }
	}
}

func boundedText(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v)
	if len(v) > max {
		v = v[:max]
		for !utf8.ValidString(v) {
			v = v[:len(v)-1]
		}
	}
	return strings.TrimSpace(v)
}

func (g graphAlert) projection() Evidence {
	severity := "low"
	if strings.EqualFold(g.Severity, "medium") {
		severity = "medium"
	}
	if strings.EqualFold(g.Severity, "high") {
		severity = "high"
	}
	e := Evidence{AlertID: g.ID, TenantID: strings.ToLower(g.TenantID), Title: boundedText(g.Title, 200), Severity: severity,
		Status: boundedText(g.Status, 64), IncidentID: boundedText(g.IncidentID, 128), UpdatedAt: g.Updated.UTC()}
	if e.Title == "" {
		e.Title = "Microsoft Defender endpoint alert"
	}
	devices := map[Device]bool{}
	files := map[File]bool{}
	for _, item := range g.Evidence {
		switch strings.TrimPrefix(item.Type, "#") {
		case "microsoft.graph.security.deviceEvidence":
			d := Device{boundedText(item.MDEDeviceID, 128), boundedText(item.DeviceDNSName, 128), boundedText(item.OSPlatform, 64), boundedText(item.Verdict, 64)}
			if d.ID != "" || d.Name != "" {
				devices[d] = true
			}
		case "microsoft.graph.security.fileEvidence":
			f := File{Name: boundedText(item.FileDetails.FileName, 128), DeviceID: boundedText(item.MDEDeviceID, 128), Verdict: boundedText(item.Verdict, 64)}
			if sha256Text.MatchString(item.FileDetails.SHA256) {
				f.SHA256 = strings.ToLower(item.FileDetails.SHA256)
			}
			if f.Name != "" || f.SHA256 != "" {
				files[f] = true
			}
		}
	}
	for d := range devices {
		e.Devices = append(e.Devices, d)
	}
	slices.SortFunc(e.Devices, func(a, b Device) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Verdict, b.Verdict))
	})
	for f := range files {
		e.Files = append(e.Files, f)
	}
	slices.SortFunc(e.Files, func(a, b File) int {
		return cmp.Or(cmp.Compare(a.SHA256, b.SHA256), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.DeviceID, b.DeviceID), cmp.Compare(a.Verdict, b.Verdict))
	})
	e.Devices = e.Devices[:min(len(e.Devices), evidenceLimit)]
	e.Files = e.Files[:min(len(e.Files), evidenceLimit)]
	return e
}
