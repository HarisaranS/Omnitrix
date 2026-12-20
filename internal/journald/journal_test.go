package journald

import (
	"bytes"
	"testing"
)

func TestJournalReplayPayloadIsStable(t *testing.T) {
	a := []byte(`{"MESSAGE":"Failed publickey for invalid user guest from 192.0.2.2 port 22 ssh2","_COMM":"sshd-session","__CURSOR":"fixture","__REALTIME_TIMESTAMP":"1760000000000001"}`)
	b := []byte(`{"__REALTIME_TIMESTAMP":"1760000000000001","__CURSOR":"fixture","_COMM":"sshd-session","MESSAGE":"Failed publickey for invalid user guest from 192.0.2.2 port 22 ssh2"}`)
	first, err := normalize("host", a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := normalize("host", b)
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.ID != second.Record.ID || !bytes.Equal(first.Record.Raw, second.Record.Raw) ||
		first.Record.Normalized["actor"] != "guest" || first.Record.Normalized["class_uid"] != 3002 {
		t.Fatalf("unexpected SSH replay records: %+v %+v", first, second)
	}
}
