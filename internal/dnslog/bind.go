package dnslog

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const DNSClass = 4003
const QueryActivity = 1
const BlockedStatus = 2

type Evidence struct {
	Vendor       string `json:"vendor"`
	Query        string `json:"query"`
	Type         string `json:"query_type"`
	ClientIP     string `json:"client_ip"`
	ClientPort   uint16 `json:"client_port"`
	PolicyAction string `json:"policy_action"`
	Rule         string `json:"policy_rule"`
	MatchedName  string `json:"matched_name"`
}

var rrType = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}$`)
var rpzRewrite = regexp.MustCompile(`^client (?:@0x[0-9A-Fa-f]+ )?([^ ]+) \(([^ ]+)\): rpz QNAME (NXDOMAIN|NODATA|DROP) rewrite ([^ ]+) via ([^ ]+)$`)

func validName(value string, wildcard bool) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for i, label := range strings.Split(value, ".") {
		if wildcard && i == 0 && label == "*" {
			continue
		}
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

func (e Evidence) Valid() bool {
	ip, err := netip.ParseAddr(e.ClientIP)
	return e.Vendor == "bind9" && err == nil && ip.Zone() == "" &&
		(e.PolicyAction == "NXDOMAIN" || e.PolicyAction == "NODATA" || e.PolicyAction == "DROP") &&
		validName(e.Query, false) && validName(e.MatchedName, false) && validName(e.Rule, true) && rrType.MatchString(e.Type)
}

// ParseBIND recognizes explicit blocking QNAME Response Policy Zone rewrites.
// Regular query errors and policy passthrough are intentionally unclassified.
func ParseBIND(body string) (Evidence, bool) {
	match := rpzRewrite.FindStringSubmatch(body)
	if match == nil {
		return Evidence{}, false
	}
	client, rawPort, ok := strings.Cut(match[1], "#")
	ip, ipErr := netip.ParseAddr(client)
	port, portErr := strconv.ParseUint(rawPort, 10, 16)
	rr := strings.Split(match[4], "/")
	if !ok || ipErr != nil || portErr != nil || len(rr) != 3 || rr[2] != "IN" {
		return Evidence{}, false
	}
	name := func(input string) string { return strings.ToLower(strings.TrimSuffix(input, ".")) }
	result := Evidence{Vendor: "bind9", Query: name(match[2]), ClientIP: ip.String(), ClientPort: uint16(port),
		Type: rr[1], PolicyAction: match[3], Rule: name(match[5]), MatchedName: name(rr[0])}
	return result, result.Valid()
}
