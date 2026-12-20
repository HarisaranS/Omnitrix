package sysloggateway

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/cef"
	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/dnslog"
	"github.com/HarisaranS/Omnitrix/internal/emailgateway"
	"github.com/HarisaranS/Omnitrix/internal/firewall"
	"github.com/HarisaranS/Omnitrix/internal/sshlog"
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
	message := sshlog.Display(body, 4096)
	if message == "" {
		message = sshlog.Display(parts[3], 48) + " syslog message"
	}
	if string(parts[3]) == "sshd" || string(parts[3]) == "sshd-session" {
		if user, ok := sshlog.FailureActor(message); ok {
			class, activity, status, actor = 3002, 1, 2, user
		}
	}
	raw := Evidence{Message: string(frame)}
	if !utf8.Valid(frame) {
		raw = Evidence{Bytes: frame}
	}
	normalized := map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(),
		"class_uid": class, "activity_id": activity, "status_id": status, "actor": actor, "message": message}
	if bytes.EqualFold(parts[3], []byte("fortigate")) {
		if traffic, ok := firewall.ParseFortiGate(string(body)); ok {
			normalized["class_uid"] = firewall.NetworkClass
			normalized["activity_id"] = firewall.TrafficActivity
			normalized["status_id"] = traffic.Status()
			normalized["message"] = traffic.Message()
			normalized["firewall"] = traffic
		}
	}
	if bytes.EqualFold(parts[3], []byte("named")) {
		if dns, ok := dnslog.ParseBIND(string(body)); ok {
			normalized["class_uid"] = dnslog.DNSClass
			normalized["activity_id"] = dnslog.QueryActivity
			normalized["status_id"] = dnslog.BlockedStatus
			normalized["message"] = "BIND DNS query blocked: " + dns.Query + " (" + dns.PolicyAction + ")"
			normalized["dns"] = dns
		}
	}
	if bytes.EqualFold(parts[3], []byte("fortimail")) {
		if email, ok := emailgateway.ParseFortiMail(string(body)); ok {
			normalized["class_uid"] = emailgateway.EmailClass
			normalized["activity_id"] = emailgateway.ScanActivity
			normalized["status_id"] = emailgateway.BlockedStatus
			normalized["message"] = "FortiMail phishing email rejected · " + email.SessionID
			normalized["email_gateway"] = email
		}
	}
	if bytes.HasPrefix(body, []byte("CEF:")) {
		if event, ok := cef.Parse(string(parts[3]), string(body)); ok {
			normalized["class_uid"] = cef.EventClass
			normalized["message"] = event.Vendor + " " + event.Product + " " + event.Name
			normalized["cef"] = event
		}
	}
	return record{Normalized: normalized, Raw: raw}, nil
}
