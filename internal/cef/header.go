package cef

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const EventClass = 990006

// APP-NAME identifies the relay profile; vendor/product come from the payload.
// Some vendors need a relay to convert their exported events into CEF.
var profiles = map[string]string{
	"cortex-xdr":               "palo alto networks",
	"sentinelone":              "sentinelone",
	"crowdstrike":              "crowdstrike",
	"pan-os":                   "palo alto networks",
	"checkpoint":               "check point",
	"trendmicro-deep-security": "trend micro",
	"trendmicro-apex-one":      "trend micro",
	"zscaler":                  "zscaler",
}

type Evidence struct {
	Profile  string `json:"profile"`
	Vendor   string `json:"vendor"`
	Product  string `json:"product"`
	Version  string `json:"product_version"`
	Class    string `json:"event_class"`
	Name     string `json:"name"`
	Severity string `json:"reported_severity"`
}

func validText(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}
func (e Evidence) Valid() bool {
	vendor, ok := profiles[e.Profile]
	if !ok || vendor != strings.ToLower(e.Vendor) || !validText(e.Product, 128) || !validText(e.Version, 64) ||
		!validText(e.Class, 128) || !validText(e.Name, 512) {
		return false
	}
	if level, err := strconv.Atoi(e.Severity); err == nil {
		return level >= 0 && level <= 10 && strconv.Itoa(level) == e.Severity
	}
	switch strings.ToLower(e.Severity) {
	case "unknown", "low", "medium", "high", "very-high":
		return true
	}
	return false
}

func Parse(profile, line string) (Evidence, bool) {
	profile = strings.ToLower(profile)
	if _, ok := profiles[profile]; !ok {
		return Evidence{}, false
	}
	if !strings.HasPrefix(line, "CEF:0|") && !strings.HasPrefix(line, "CEF:1|") {
		return Evidence{}, false
	}
	var fields [6]string
	var part strings.Builder
	index := 0
	for i := 6; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
			if i >= len(line) || (line[i] != '\\' && line[i] != '|') {
				return Evidence{}, false
			}
			part.WriteByte(line[i])
		case '|':
			fields[index] = part.String()
			index++
			part.Reset()
			if index == len(fields) {
				result := Evidence{profile, fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]}
				return result, result.Valid()
			}
		default:
			part.WriteByte(line[i])
		}
		if part.Len() > 512 {
			return Evidence{}, false
		}
	}
	return Evidence{}, false
}
