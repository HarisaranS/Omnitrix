package sysloggateway

import (
	"fmt"
	"github.com/HarisaranS/Omnitrix/internal/cef"
	"testing"
	"time"
)

func TestCEFProfilesNormalize(t *testing.T) {
	// The integration test's existing gateway outage flow exercises persistence.
	// These cases verify the supported formats share the validated intake contract.
	for _, fixture := range []struct{ profile, vendor string }{
		{"cortex-xdr", "Palo Alto Networks"}, {"sentinelone", "SentinelOne"}, {"crowdstrike", "CrowdStrike"}, {"pan-os", "Palo Alto Networks"},
		{"checkpoint", "Check Point"}, {"trendmicro-deep-security", "Trend Micro"}, {"trendmicro-apex-one", "Trend Micro"}, {"zscaler", "Zscaler"},
	} {
		t.Run(fixture.profile, func(t *testing.T) {
			frame := fmt.Sprintf("<14>1 - relay %s - - - CEF:0|%s|Fixture|1|alert-1|Observed \\| activity|7|src=192.0.2.4", fixture.profile, fixture.vendor)
			record, err := normalize([]byte(frame), time.Now())
			observed, ok := record.Normalized["cef"].(cef.Evidence)
			if err != nil || !ok || observed.Profile != fixture.profile || observed.Name != "Observed | activity" || record.Raw.Message != frame {
				t.Fatalf("unexpected CEF result: %+v %v", record, err)
			}
		})
	}
}
