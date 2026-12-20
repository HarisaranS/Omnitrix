package journald

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/durablespool"
	"github.com/HarisaranS/Omnitrix/internal/sshlog"
)

const IDPrefix = "journal-"

type Evidence = json.RawMessage

type Journal struct {
	Binary    string
	Directory string
}

type fields struct {
	Cursor    string          `json:"__CURSOR"`
	Timestamp string          `json:"__REALTIME_TIMESTAMP"`
	Comm      string          `json:"_COMM"`
	Message   json.RawMessage `json:"MESSAGE"`
}

func normalize(host string, raw []byte) (durablespool.Entry[Evidence], error) {
	var entry durablespool.Entry[Evidence]
	var item fields
	if err := json.Unmarshal(raw, &item); err != nil || item.Cursor == "" || len(item.Cursor) > 4096 ||
		strings.ContainsAny(item.Cursor, "\x00\n\r") || (item.Comm != "sshd" && item.Comm != "sshd-session") {
		return entry, errors.New("invalid SSH journal record")
	}
	micros, err := strconv.ParseInt(item.Timestamp, 10, 64)
	at := time.UnixMicro(micros).UnixMilli()
	if err != nil || at <= 0 || at > 253402300799999 {
		return entry, errors.New("invalid journal timestamp")
	}
	// Journald encodes binary fields and repeated fields as JSON arrays, and
	// oversized fields as null. Keep that evidence without guessing a match.
	var message string
	_ = json.Unmarshal(item.Message, &message)
	message = sshlog.Display([]byte(message), 4096)
	if message == "" {
		message = item.Comm + " journal message"
	}
	class, activity, status := 990001, 0, 0
	actor, failed := sshlog.FailureActor(message)
	if failed {
		class, activity, status = 3002, 1, 2
	}
	// Journal JSON object keys may be emitted in a different order on replay.
	var projected map[string]json.RawMessage
	if err := json.Unmarshal(raw, &projected); err != nil {
		return entry, err
	}
	canonical, err := json.Marshal(projected)
	if err != nil {
		return entry, err
	}
	digest := sha256.Sum256([]byte(host + "\x00" + item.Cursor))
	entry.Bookmark = item.Cursor
	entry.Record = collector.Record[Evidence]{ID: IDPrefix + hex.EncodeToString(digest[:]),
		Raw: canonical, Normalized: map[string]any{
			"schema_version": "1.3.0", "time": at, "class_uid": class,
			"activity_id": activity, "status_id": status, "actor": actor, "message": message,
		}}
	return entry, nil
}

type diagnostics struct{ emitted bool }

func (d *diagnostics) Write(data []byte) (int, error) {
	d.emitted = d.emitted || len(data) > 0
	return len(data), nil
}

// Read returns oldest-first bounded batches. Starting at the saved cursor and
// verifying that exact record avoids silently jumping ahead after journal vacuuming.
func (j Journal) Read(ctx context.Context, cursor durablespool.Cursor, host string) ([]durablespool.Entry[Evidence], error) {
	args := []string{"--no-pager", "--output=json",
		"--output-fields=MESSAGE,_COMM,_HOSTNAME,_SYSTEMD_UNIT,_BOOT_ID,PRIORITY"}
	limit := durablespool.BatchSize
	if cursor.Bookmark != "" {
		args = append(args, "--cursor="+cursor.Bookmark)
		limit++
	}
	if j.Directory == "" {
		args = append(args, "--system")
	} else {
		args = append(args, "--directory="+j.Directory)
	}
	args = append(args, fmt.Sprintf("--lines=+%d", limit), "_COMM=sshd", "_COMM=sshd-session")
	child, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, j.Binary, args...)
	cmd.WaitDelay = time.Second
	var stderr diagnostics
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	entries := make([]durablespool.Entry[Evidence], 0, durablespool.BatchSize)
	verified := cursor.Bookmark == ""
	for scanner.Scan() {
		entry, err := normalize(host, scanner.Bytes())
		if err != nil {
			cancel()
			return nil, err
		}
		if !verified {
			if entry.Bookmark != cursor.Bookmark || entry.Record.ID != cursor.EventID {
				cancel()
				return nil, errors.New("saved journal cursor is unavailable or points to another entry")
			}
			verified = true
			continue
		}
		if len(entries) >= durablespool.BatchSize {
			cancel()
			return nil, errors.New("journalctl exceeded the requested batch limit")
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		cancel()
		return nil, fmt.Errorf("read journalctl output: %w", err)
	}
	waited = true
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("journalctl failed: %w", err)
	}
	if stderr.emitted {
		return nil, errors.New("journalctl reported diagnostics; check journal permissions and availability")
	}
	if !verified {
		return nil, errors.New("saved journal cursor is no longer available")
	}
	return entries, nil
}
