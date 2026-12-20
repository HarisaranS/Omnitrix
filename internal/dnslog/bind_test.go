package dnslog

import "testing"

func TestBINDPolicyMessages(t *testing.T) {
	const log = "client @0x123a 2001:db8::42#53214 (Example.Test.): rpz QNAME NXDOMAIN rewrite alias.example/AAAA/IN via *.policy.test."
	event, ok := ParseBIND(log)
	if !ok || event.Query != "example.test" || event.MatchedName != "alias.example" ||
		event.PolicyAction != "NXDOMAIN" || event.Type != "AAAA" || event.ClientIP != "2001:db8::42" ||
		event.ClientPort != 53214 || event.Rule != "*.policy.test" {
		t.Fatalf("unexpected RPZ event: %+v (%t)", event, ok)
	}
	if _, ok := ParseBIND("client 192.0.2.1#123 (example.test): rpz QNAME NODATA rewrite example.test/A/IN via example.test.policy"); !ok {
		t.Fatal("wanted explicit NODATA policy block")
	}
	for _, line := range []string{
		"client @0x1 192.0.2.1#53 (missing.test): query failed (NXDOMAIN)",
		"client @0x1 192.0.2.1#53 (example.test): rpz QNAME PASSTHRU rewrite example.test/A/IN via example.test.policy",
		"client @0x1 192.0.2.1#99999 (example.test): rpz QNAME DROP rewrite example.test/A/IN via example.test.policy",
		"client @0x1 wrong-ip#53 (example.test): rpz QNAME DROP rewrite example.test/A/IN via example.test.policy",
	} {
		if _, ok := ParseBIND(line); ok {
			t.Errorf("classified non-block: %q", line)
		}
	}
}
