package sshlog

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var failure = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?([^ ]{1,128}) from [^ ]+ port [0-9]+(?: |$)`)

func FailureActor(message string) (string, bool) {
	match := failure.FindStringSubmatch(message)
	if match == nil {
		return "", false
	}
	return Display([]byte(match[1]), 256), true
}

func Display(data []byte, limit int) string {
	text := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(data), "�"))
	if len(text) > limit {
		text = text[:limit]
		for !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
	}
	return text
}
