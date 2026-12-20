package sysloggateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFrameAndNormalization(t *testing.T) {
	received := time.Unix(1700000000, 0)
	const message = "<13>1 - host sshd 123 - [example@123 user=\"x\\]y\"][next@123 key=\"value\"] Failed password for invalid user demo from 192.0.2.3 port 22 ssh2\ncontinuation"
	reader := bufio.NewReader(strings.NewReader(fmt.Sprintf("%d %s%d %s", len(message), message, len(message), message)))
	for range 2 {
		frame, err := readFrame(reader)
		if err != nil || string(frame) != message {
			t.Fatalf("frame mismatch: %q, %v", frame, err)
		}
		event, err := normalize(frame, received)
		if err != nil || event.Raw.Message != message || event.Normalized["class_uid"] != 3002 ||
			event.Normalized["actor"] != "demo" || event.Normalized["time"] != received.UnixMilli() {
			t.Fatalf("unexpected event: %+v, %v", event, err)
		}
	}
	for input, want := range map[string]error{"0 ": errFrame, "16385 ": errFrame, "0001 x": errFrame, "4 xx": io.ErrUnexpectedEOF} {
		if _, err := readFrame(bufio.NewReader(strings.NewReader(input))); !errors.Is(err, want) {
			t.Errorf("frame %q returned %v, want %v", input, err, want)
		}
	}
	invalid := []byte("<13>1 - host daemon - - [incomplete")
	if _, err := normalize(invalid, received); !errors.Is(err, errMessage) {
		t.Fatalf("unexpected rejection: %v", err)
	}
}

func TestSpoolBackpressureAndRestart(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	spool, err := OpenSpool(path, "https://soc.example/api/v1/ingest/events", "token-a", 1<<20, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { spool.Close() }()
	event, err := normalize([]byte("<13>1 - host daemon - - - fixture"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.enqueue(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stop()
	if err := spool.enqueue(ctx, event); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wanted backpressure at capacity, got %v", err)
	}
	items, err := spool.next(context.Background())
	if err != nil || len(items) != 1 {
		t.Fatalf("unexpected durable queue: %+v, %v", items, err)
	}
	if err := spool.acknowledge(items); err != nil {
		t.Fatal(err)
	}
	spool.Close()
	rotated, err := OpenSpool(path, "https://soc.example/api/v1/ingest/events", "token-b", 1<<20, 1)
	if err != nil {
		t.Fatalf("expected to rotate credential of empty spool: %v", err)
	}
	spool = rotated
}
