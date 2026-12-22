package main

import (
	"strings"
	"testing"
)

func TestAdvancedHuntConditions(t *testing.T) {
	for _, input := range []string{"raw = hidden", "message ~", "actor == \"bad\"\x00", "source = \"unterminated", strings.Repeat("class_uid = 3002\n", 13), "actor = " + strings.Repeat("x", 513), strings.Repeat(" ", 2049)} {
		if _, err := parseHunt(input); err == nil {
			t.Errorf("accepted invalid expression of length %d", len(input))
		}
		if (huntFilters{Period: "24h", Expression: input}).valid() {
			t.Error("invalid hunt could be saved")
		}
	}
	lines, err := parseHunt("actor = \"two words\"\r\n\n message ~ 50%_off\nstatus_id != 1")
	if err != nil || len(lines) != 3 {
		t.Fatalf("conditions %v, error %v", lines, err)
	}
	if lines[0].value != "two words" || lines[1].value != "50%_off" || !strings.Contains(lines[1].clause, "strpos") {
		t.Fatal("literal search changed")
	}
	for _, line := range lines {
		if !strings.Contains(line.clause, "$%d") || strings.Contains(line.clause, line.value) {
			t.Fatal("expected a bound parameter")
		}
	}
}
