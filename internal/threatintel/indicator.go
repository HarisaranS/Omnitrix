package threatintel

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	MISPSnapshotPath   = "/api/v1/ingest/misp/snapshot"
	MISPIndicatorLimit = 5000
	MISPFeedPrefix     = "misp/"
)

type Indicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type MISPSnapshot struct {
	StartedAt  time.Time   `json:"started_at"`
	Indicators []Indicator `json:"indicators"`
}

var indicatorLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var indicatorHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func Canonical(kind, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case "ipv4", "ipv6":
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" || (kind == "ipv4" && !addr.Is4()) || (kind == "ipv6" && (!addr.Is6() || addr.Is4In6())) {
			return ""
		}
		return addr.String()
	case "domain":
		value = strings.TrimSuffix(value, ".")
		if len(value) > 253 || !strings.Contains(value, ".") {
			return ""
		}
		if _, err := netip.ParseAddr(value); err == nil {
			return ""
		}
		for _, label := range strings.Split(value, ".") {
			if !indicatorLabel.MatchString(label) {
				return ""
			}
		}
		return value
	case "sha256":
		if indicatorHash.MatchString(value) {
			return value
		}
	}
	return ""
}
