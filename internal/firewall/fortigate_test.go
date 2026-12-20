package firewall

import "testing"

func TestFortiGateTraffic(t *testing.T) {
	const body = `logid="0000000013" type="traffic" subtype="forward" srcip=2001:db8::1 dstip=2001:db8::2 dstport=443 proto=6 action="deny" policyid=0`
	denied, ok := ParseFortiGate(body + ` msg="some \"escaped\" data action=accept"`)
	if !ok || denied.Status() != 2 || denied.PolicyID == nil || *denied.PolicyID != 0 ||
		denied.SourcePort != nil || denied.Message() != "FortiGate traffic deny: 2001:db8::1 → [2001:db8::2]:443" {
		t.Fatalf("unexpected deny result: %+v %t", denied, ok)
	}
	for _, malformed := range []string{
		body + ` action=accept`,
		body + ` msg="unterminated`,
		body + ` msg="value"spoof=1`,
		`logid=0000000013 type=traffic subtype=forward msg="srcip=192.0.2.1 dstip=192.0.2.2 proto=6 action=deny"`,
		`logid=0000000013 type=traffic subtype=forward srcip=192.0.2.1 dstip=192.0.2.2 proto=256 action=deny`,
		`logid=0000000013 type=utm subtype=forward srcip=192.0.2.1 dstip=192.0.2.2 proto=6 action=deny`,
	} {
		if _, ok := ParseFortiGate(malformed); ok {
			t.Errorf("classified invalid traffic: %q", malformed)
		}
	}
	allowed, ok := ParseFortiGate(`logid=0000000013 type=traffic subtype=forward srcip=192.0.2.1 dstip=192.0.2.2 srcport=0 proto=6 action=close`)
	if !ok || allowed.Status() != 1 || allowed.SourcePort == nil || *allowed.SourcePort != 0 {
		t.Fatalf("unexpected allow result: %+v, %t", allowed, ok)
	}
}
