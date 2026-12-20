package windowsevent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/durablespool"
)

const (
	BatchSize        = durablespool.BatchSize
	maxEventBytes    = 12 << 10
	maxBookmarkBytes = 4 << 10
)

type Cursor = durablespool.Cursor

type Observation struct {
	XML      string
	Bookmark string
}

type Reader func(context.Context, Cursor, string) ([]Observation, error)

type Evidence struct {
	XML string `json:"windows_event_xml"`
}

type EventRecord = collector.Record[Evidence]

type failedSignIn struct {
	XMLName xml.Name `xml:"http://schemas.microsoft.com/win/2004/08/events/event Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID  uint16 `xml:"EventID"`
		RecordID uint64 `xml:"EventRecordID"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
		Time     struct {
			At string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func normalizeXML(hostID, data string) (EventRecord, error) {
	var event failedSignIn
	if len(data) == 0 || len(data) > maxEventBytes || xml.Unmarshal([]byte(data), &event) != nil {
		return EventRecord{}, errors.New("invalid or oversized Windows event XML")
	}
	system := event.System
	at, err := time.Parse(time.RFC3339Nano, system.Time.At)
	if err != nil || at.UnixMilli() <= 0 || at.UnixMilli() > 253402300799999 ||
		system.Provider.Name != "Microsoft-Windows-Security-Auditing" || system.EventID != 4625 ||
		system.Channel != "Security" || system.RecordID == 0 || system.Computer == "" {
		return EventRecord{}, errors.New("invalid Windows Security event 4625")
	}
	var user, domain string
	for _, field := range event.Data {
		switch field.Name {
		case "TargetUserName":
			user = field.Value
		case "TargetDomainName":
			domain = field.Value
		}
	}
	actor := user
	if user == "-" {
		actor = ""
	} else if user != "" && domain != "" && domain != "-" {
		actor = domain + "\\" + user
	}
	actor = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, actor)
	if len(actor) > 256 {
		actor = actor[:256]
		for !utf8.ValidString(actor) {
			actor = actor[:len(actor)-1]
		}
	}
	key := strings.Join([]string{hostID, system.Channel, strconv.FormatUint(system.RecordID, 10), at.UTC().Format(time.RFC3339Nano)}, "\x00")
	digest := sha256.Sum256([]byte(key))
	record := EventRecord{ID: "win4625-" + hex.EncodeToString(digest[:]),
		Normalized: map[string]any{"schema_version": "1.3.0", "time": at.UnixMilli(), "class_uid": 3002,
			"activity_id": 1, "status_id": 2, "actor": actor, "message": "Windows failed sign-in (4625)"}}
	record.Raw.XML = data
	return record, nil
}
