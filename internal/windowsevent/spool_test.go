package windowsevent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const fixture = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><EventRecordID>42</EventRecordID>
<Channel>Security</Channel><Computer>workstation.example</Computer><TimeCreated SystemTime="2026-01-01T00:00:00.1234567Z"/></System>
<EventData><Data Name="TargetDomainName">LAB</Data><Data Name="TargetUserName">alice</Data></EventData>
</Event>`

func TestSpoolRecoversAcknowledgedFile(t *testing.T) {
	dir := t.TempDir()
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event, err := normalizeXML("test-host", fixture)
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprintf(w, `[{"id":%q,"index":0,"status":"accepted"}]`, event.ID)
	}))
	defer target.Close()
	const token = "windows-collector-test-token"
	url := target.URL + "/api/v1/ingest/events"
	open := func(token string) *Spool {
		t.Helper()
		s, err := Open(dir, url, token, "test-host", 1)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(token)
	defer func() { s.Close() }()
	if duplicate, err := Open(dir, url, token, "test-host", 1); err == nil {
		duplicate.Close()
		t.Fatal("opened already locked Windows spool")
	}
	ctx := context.Background()
	n, err := s.Collect(ctx, func(context.Context, Cursor, string) ([]Observation, error) {
		return []Observation{{XML: fixture, Bookmark: "42"}}, nil
	})
	if err != nil || n != 1 {
		t.Fatalf("expected one durably queued event: %d %v", n, err)
	}
	name := filepath.Join(dir, "00000000000000000001.batch")
	saved, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	n, err = s.Forward(ctx, target.Client())
	if err != nil || n != 1 {
		t.Fatalf("expected one acknowledged event: %d %v", n, err)
	}
	s.Close()
	// Model a crash after checkpoint publication and before directory deletion.
	if err := os.WriteFile(name, saved, 0600); err != nil {
		t.Fatal(err)
	}
	s = open("rotated-test-token")
	if s.Pending() != 0 {
		t.Fatal("an already acknowledged batch re-entered the queue")
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatalf("stale batch was not removed: %v", err)
	}
	n, err = s.Collect(ctx, func(_ context.Context, cursor Cursor, _ string) ([]Observation, error) {
		if cursor.Bookmark != "42" {
			t.Errorf("lost acknowledged bookmark: %+v", cursor)
		}
		return nil, nil
	})
	if err != nil || n != 0 {
		t.Fatalf("unexpected replay: %d %v", n, err)
	}
}
