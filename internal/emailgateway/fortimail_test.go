package emailgateway

import "testing"

func TestFortiMailPhishingReject(t *testing.T) {
	const rejected = `type=statistics session_id="queue-41" classifier="0x33" disposition="0x04" subject="quoted \"text\""`
	event, ok := ParseFortiMail(rejected)
	if !ok || event.SessionID != "queue-41" || event.Verdict != "phishing" {
		t.Fatalf("unexpected FortiMail evidence: %+v (%t)", event, ok)
	}
	for _, line := range []string{
		rejected + ` disposition=0x80000`,
		`type=statistics session_id=q classifier=0x33 disposition=0x80004`,
		`type=statistics session_id=q classifier=0x17 disposition=0x4`,
		`type=statistics session_id=q subject="classifier=0x33 disposition=0x4"`,
		`type=antispam session_id=q classifier=0x33 disposition=0x4`,
	} {
		if _, ok := ParseFortiMail(line); ok {
			t.Errorf("classified an ambiguous or non-phishing record: %q", line)
		}
	}
}
