package firewall

import (
	"github.com/HarisaranS/Omnitrix/internal/logfmtfields"
	"net/netip"
	"strconv"
)

const (
	NetworkClass    = 4001
	TrafficActivity = 6
)

type Evidence struct {
	Vendor          string  `json:"vendor"`
	Action          string  `json:"action"`
	Subtype         string  `json:"subtype"`
	SourceIP        string  `json:"src_ip"`
	DestinationIP   string  `json:"dst_ip"`
	SourcePort      *uint16 `json:"src_port,omitempty"`
	DestinationPort *uint16 `json:"dst_port,omitempty"`
	Protocol        uint8   `json:"protocol"`
	PolicyID        *uint32 `json:"policy_id,omitempty"`
}

func parseIP(value string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(value)
	return ip, err == nil && ip.Zone() == ""
}

func (e Evidence) Valid() bool {
	_, src := parseIP(e.SourceIP)
	_, dst := parseIP(e.DestinationIP)
	return e.Vendor == "fortigate" && (e.Subtype == "forward" || e.Subtype == "local") &&
		src && dst && validAction(e.Action)
}

func validAction(action string) bool {
	if len(action) == 0 || len(action) > 32 {
		return false
	}
	for _, c := range action {
		if (c < 'a' || c > 'z') && c != '-' {
			return false
		}
	}
	return true
}

func (e Evidence) Status() int {
	switch e.Action {
	case "deny":
		return 2
	case "accept", "start", "close", "timeout", "client-rst", "server-rst":
		return 1
	default:
		return 0
	}
}

func address(ip string, port *uint16) string {
	if port == nil {
		return ip
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return netip.AddrPortFrom(addr, *port).String()
}

func (e Evidence) Message() string {
	return "FortiGate traffic " + e.Action + ": " + address(e.SourceIP, e.SourcePort) +
		" → " + address(e.DestinationIP, e.DestinationPort)
}

func unsigned[T ~uint16 | ~uint32](values map[string]string, key string, bits int) (*T, bool) {
	text, exists := values[key]
	if !exists {
		return nil, true
	}
	n, err := strconv.ParseUint(text, 10, bits)
	if err != nil {
		return nil, false
	}
	value := T(n)
	return &value, true
}

// ParseFortiGate recognizes the FortiOS default key-value TRAFFIC format.
func ParseFortiGate(body string) (Evidence, bool) {
	fields, ok := logfmtfields.Parse(body, "type", "subtype", "logid", "action", "srcip", "dstip", "srcport", "dstport", "proto", "policyid")
	if !ok || fields["type"] != "traffic" || len(fields["logid"]) != 10 {
		return Evidence{}, false
	}
	for _, r := range fields["logid"] {
		if r < '0' || r > '9' {
			return Evidence{}, false
		}
	}
	proto, err := strconv.ParseUint(fields["proto"], 10, 8)
	src, srcOK := parseIP(fields["srcip"])
	dst, dstOK := parseIP(fields["dstip"])
	if err != nil || !srcOK || !dstOK {
		return Evidence{}, false
	}
	srcPort, sportOK := unsigned[uint16](fields, "srcport", 16)
	dstPort, dportOK := unsigned[uint16](fields, "dstport", 16)
	policy, policyOK := unsigned[uint32](fields, "policyid", 32)
	result := Evidence{Vendor: "fortigate", Action: fields["action"], Subtype: fields["subtype"],
		SourceIP: src.String(), DestinationIP: dst.String(), SourcePort: srcPort, DestinationPort: dstPort,
		Protocol: uint8(proto), PolicyID: policy}
	return result, sportOK && dportOK && policyOK && result.Valid()
}
