package sysloggateway

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

const maxFrame = 16 << 10

type Evidence struct {
	Message string `json:"syslog,omitempty"`
	Bytes   []byte `json:"syslog_base64,omitempty"`
}

type record = collector.Record[Evidence]

var (
	errFrame   = errors.New("invalid or oversized syslog frame")
	errMessage = errors.New("invalid RFC 5424 message")
	sshFailure = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?([^ ]{1,128}) from [^ ]+ port [0-9]+(?: |$)`)
)

// readFrame accepts RFC 6587 octet counting. Embedded line breaks never split an event.
func readFrame(r *bufio.Reader) ([]byte, error) {
	size := 0
	for i := 0; i <= 5; i++ {
		b, err := r.ReadByte()
		if err != nil {
			if i != 0 && errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if b == ' ' && i > 0 {
			frame := make([]byte, size)
			_, err := io.ReadFull(r, frame)
			return frame, err
		}
		if b < '0' || b > '9' || (i == 0 && b == '0') {
			return nil, errFrame
		}
		size = size*10 + int(b-'0')
		if size > maxFrame {
			return nil, errFrame
		}
	}
	return nil, errFrame
}

func messageBody(data []byte) ([]byte, bool) {
	if len(data) == 0 {
		return nil, false
	}
	if data[0] == '-' {
		data = data[1:]
	} else if data[0] == '[' {
		for len(data) > 0 && data[0] == '[' {
			end := 1
			inQuote := false
			for end < len(data) {
				b := data[end]
				if inQuote && b == '\\' && end+1 < len(data) {
					end += 2
					continue
				}
				if b == '"' {
					inQuote = !inQuote
				}
				if b == ']' && !inQuote {
					break
				}
				end++
			}
			if end == len(data) {
				return nil, false
			}
			data = data[end+1:]
		}
	} else {
		return nil, false
	}
	if len(data) == 0 {
		return nil, true
	}
	if data[0] != ' ' {
		return nil, false
	}
	return bytes.TrimPrefix(data[1:], []byte("\xef\xbb\xbf")), true
}

func displayText(data []byte, limit int) string {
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

func normalize(frame []byte, received time.Time) (record, error) {
	parts := bytes.SplitN(frame, []byte(" "), 7)
	if len(parts) != 7 || len(parts[0]) < 4 || parts[0][0] != '<' || !bytes.HasSuffix(parts[0], []byte(">1")) {
		return record{}, errMessage
	}
	priority := parts[0][1 : len(parts[0])-2]
	if len(priority) > 3 || (len(priority) > 1 && priority[0] == '0') {
		return record{}, errMessage
	}
	for _, b := range priority {
		if b < '0' || b > '9' {
			return record{}, errMessage
		}
	}
	pri, err := strconv.Atoi(string(priority))
	if err != nil || pri > 191 {
		return record{}, errMessage
	}
	at := received
	if string(parts[1]) != "-" {
		at, err = time.Parse(time.RFC3339Nano, string(parts[1]))
		if err != nil || at.UnixMilli() <= 0 || at.UnixMilli() > 253402300799999 {
			return record{}, errMessage
		}
	}
	for i, max := range []int{255, 48, 128, 32} {
		field := parts[i+2]
		if len(field) == 0 || len(field) > max {
			return record{}, errMessage
		}
		for _, b := range field {
			if b < 33 || b > 126 {
				return record{}, errMessage
			}
		}
	}
	body, ok := messageBody(parts[6])
	if !ok {
		return record{}, errMessage
	}
	class, activity, status := 990001, 0, 0 // Omnitrix extension for unclassified Syslog.
	actor := ""
	message := displayText(body, 4096)
	if message == "" {
		message = displayText(parts[3], 48) + " syslog message"
	}
	if string(parts[3]) == "sshd" || string(parts[3]) == "sshd-session" {
		if match := sshFailure.FindStringSubmatch(message); match != nil {
			class, activity, status, actor = 3002, 1, 2, displayText([]byte(match[1]), 256)
		}
	}
	raw := Evidence{Message: string(frame)}
	if !utf8.Valid(frame) {
		raw = Evidence{Bytes: frame}
	}
	return record{Normalized: map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(),
		"class_uid": class, "activity_id": activity, "status_id": status, "actor": actor, "message": message}, Raw: raw}, nil
}
