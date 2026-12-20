package emailgateway

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/HarisaranS/Omnitrix/internal/logfmtfields"
)

const EmailClass = 4009
const ScanActivity = 3
const BlockedStatus = 2

type Evidence struct {
	Vendor      string `json:"vendor"`
	Verdict     string `json:"verdict"`
	Disposition string `json:"disposition"`
	SessionID   string `json:"session_id"`
}

var sessionID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

func (e Evidence) Valid() bool {
	return e.Vendor == "fortimail" && e.Verdict == "phishing" && e.Disposition == "reject" && sessionID.MatchString(e.SessionID)
}

// ParseFortiMail recognizes FortiGuard Phishing with an unambiguous SMTP reject.
// Other classifiers and compound dispositions stay available as raw Syslog.
func ParseFortiMail(body string) (Evidence, bool) {
	fields, ok := logfmtfields.Parse(body, "type", "classifier", "disposition", "session_id")
	if !ok || fields["type"] != "statistics" {
		return Evidence{}, false
	}
	parseHex := func(value string) (uint64, error) {
		return strconv.ParseUint(strings.TrimPrefix(strings.ToLower(value), "0x"), 16, 32)
	}
	classifier, classErr := parseHex(fields["classifier"])
	disposition, dispositionErr := parseHex(fields["disposition"])
	if classErr != nil || dispositionErr != nil || classifier != 0x33 || disposition != 0x04 ||
		!strings.HasPrefix(strings.ToLower(fields["classifier"]), "0x") ||
		!strings.HasPrefix(strings.ToLower(fields["disposition"]), "0x") {
		return Evidence{}, false
	}
	event := Evidence{Vendor: "fortimail", Verdict: "phishing", Disposition: "reject", SessionID: fields["session_id"]}
	return event, event.Valid()
}
