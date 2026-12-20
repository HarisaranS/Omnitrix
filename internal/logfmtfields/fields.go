package logfmtfields

import (
	"slices"
	"strings"
)

func keyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func separator(c byte) bool { return c == ' ' || c == '\t' }

// Keep only fields used for normalization. Still consume complete quoted
// values so that text inside a message cannot impersonate a key.
func Parse(input string, wanted ...string) (map[string]string, bool) {
	values := make(map[string]string, len(wanted))
	for i := 0; i < len(input); {
		if separator(input[i]) {
			i++
			continue
		}
		start := i
		for i < len(input) && keyChar(input[i]) {
			i++
		}
		if i == start || i == len(input) || input[i] != '=' {
			return nil, false
		}
		key := input[start:i]
		i++
		if i == len(input) {
			return nil, false
		}
		var value string
		if input[i] == '"' {
			var quoted strings.Builder
			i++
			for i < len(input) && input[i] != '"' {
				if input[i] == '\\' && i+1 < len(input) && (input[i+1] == '\\' || input[i+1] == '"') {
					i++
				}
				quoted.WriteByte(input[i])
				i++
			}
			if i == len(input) {
				return nil, false
			}
			i++
			value = quoted.String()
		} else {
			start = i
			for i < len(input) && !separator(input[i]) {
				if input[i] <= ' ' || input[i] == '"' {
					return nil, false
				}
				i++
			}
			if i == start {
				return nil, false
			}
			value = input[start:i]
		}
		if i < len(input) && !separator(input[i]) {
			return nil, false
		}
		if slices.Contains(wanted, key) {
			if _, duplicate := values[key]; duplicate {
				return nil, false
			}
			values[key] = value
		}
	}
	return values, true
}
