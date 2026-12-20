//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/durablespool"
	"github.com/HarisaranS/Omnitrix/internal/journald"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func sshJournalFixture(t *testing.T) journald.Journal {
	t.Helper()
	dir := t.TempDir()
	var export strings.Builder
	var jsonLines strings.Builder
	now := time.Now().Add(-time.Minute).UnixMicro()
	for i := range 12 {
		comm, message := "sshd", "Failed password for alice from 192.0.2.2 port 22 ssh2"
		switch i {
		case 3:
			comm = "unrelated"
		case 8:
			comm = "sshd-session"
		case 11:
			message = "Disconnected from 192.0.2.2 port 22"
		}
		fields := map[string]string{
			"__REALTIME_TIMESTAMP":  strconv.FormatInt(now+int64(i), 10),
			"__MONOTONIC_TIMESTAMP": strconv.Itoa(100000 + i),
			"_BOOT_ID":              "11111111111111111111111111111111",
			"_MACHINE_ID":           "22222222222222222222222222222222",
			"_HOSTNAME":             "fixture",
			"_COMM":                 comm,
			"MESSAGE":               message,
		}
		for key, value := range fields {
			fmt.Fprintf(&export, "%s=%s\n", key, value)
		}
		export.WriteByte('\n')
		fields["__CURSOR"] = fmt.Sprintf("fixture-%03d", i)
		line, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&jsonLines, string(line))
	}
	if tool := os.Getenv("OMNITRIX_JOURNAL_REMOTE"); tool != "" {
		journalctl, err := exec.LookPath("journalctl")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, tool, "--output="+filepath.Join(dir, "fixture.journal"), "--split-mode=none", "-")
		command.Stdin = strings.NewReader(export.String())
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("create journal fixture: %v %s", err, output)
		}
		t.Log("using real systemd journal files and journalctl")
		return journald.Journal{Binary: journalctl, Directory: dir}
	}

	// Keep the outage test runnable in CI without installing an extra package.
	// Fixture mode substitutes the command boundary while exercising the actual
	// reader, spool, acknowledgement, intake, and detection paths.
	const helper = `#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
assert "_COMM=sshd" in args and "_COMM=sshd-session" in args
directory = next(arg.split("=",1)[1] for arg in args if arg.startswith("--directory="))
cursor = next((arg.split("=",1)[1] for arg in args if arg.startswith("--cursor=")), "")
limit = int(next(arg.split("=",1)[1] for arg in args if arg.startswith("--lines=+")))
count = 0
for line in pathlib.Path(directory, "fixture.jsonl").read_text().splitlines():
    record = json.loads(line)
    if record["_COMM"] not in ("sshd", "sshd-session") or record["__CURSOR"] < cursor:
        continue
    print(line)
    count += 1
    if count == limit:
        break
`
	if err := os.WriteFile(filepath.Join(dir, "fixture.jsonl"), []byte(jsonLines.String()), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(binary, []byte(helper), 0700); err != nil {
		t.Fatal(err)
	}
	return journald.Journal{Binary: binary, Directory: dir}
}

func TestJournaldOutage(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE to exercise journal intake and detection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	now := time.Now().UnixNano()
	a, b := fmt.Sprintf("journal-a-%d", now), fmt.Sprintf("journal-b-%d", now)
	const tokenA = "journald-collector-workspace-a-fixture"
	const tokenB = "journald-collector-workspace-b-fixture"
	app := server{db: store{pool}, config: configuration{
		Tenants: []string{a, b},
		byDigest: map[[sha256.Size]byte]collector{
			sha256.Sum256([]byte(tokenA)): {Tenant: a, Source: "journald"},
			sha256.Sum256([]byte(tokenB)): {Tenant: b, Source: "journald"},
		},
	}}
	routes := app.routes(http.NotFoundHandler())
	const (
		offline = iota
		dropAcknowledgement
		online
	)
	var state atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch state.Load() {
		case online:
			routes.ServeHTTP(w, r)
			return
		case dropAcknowledgement:
			result := httptest.NewRecorder()
			routes.ServeHTTP(result, r)
			if result.Code != http.StatusOK {
				t.Errorf("intake failed before dropping acknowledgement: %d", result.Code)
			}
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer upstream.Close()
	journal := sshJournalFixture(t)
	target := upstream.URL + "/api/v1/ingest/events"
	dirA, dirB := t.TempDir(), t.TempDir()
	config := func(dir, token string) durablespool.Config {
		return durablespool.Config{Path: dir, Target: target, Token: token, Host: "journal-fixture",
			Stream: "journald-ssh:" + journal.Directory, IDPrefix: journald.IDPrefix, MaxBatches: 1}
	}
	open := func(dir, token string) *durablespool.Spool[journald.Evidence] {
		t.Helper()
		s, err := durablespool.Open[journald.Evidence](config(dir, token))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sA, sB := open(dirA, tokenA), open(dirB, tokenB)
	defer func() {
		if sA != nil {
			sA.Close()
		}
	}()
	defer sB.Close()
	collect := func(s *durablespool.Spool[journald.Evidence], expected int) {
		t.Helper()
		if n, err := s.Collect(ctx, journal.Read); err != nil || n != expected {
			t.Fatalf("collect returned %d, expected %d: %v", n, expected, err)
		}
	}
	forward := func(s *durablespool.Spool[journald.Evidence], expected int, disconnected bool) {
		t.Helper()
		n, err := s.Forward(ctx, upstream.Client())
		var delivery durablespool.DeliveryError
		if n != expected || (disconnected && !errors.As(err, &delivery)) || (!disconnected && err != nil) {
			t.Fatalf("forward returned %d, expected %d, disconnected=%t: %v", n, expected, disconnected, err)
		}
	}
	count := func(tenant string) int {
		t.Helper()
		var n int
		err := app.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.events WHERE source='journald'`).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	collect(sA, 8)
	forward(sA, 0, true)
	collect(sA, 0) // A full spool cannot advance its journal cursor.
	collect(sB, 8)
	forward(sB, 0, true)
	if count(a) != 0 || count(b) != 0 {
		t.Fatal("events reached intake before the connection recovered")
	}
	sA.Close()
	sA = nil
	if cross, err := durablespool.Open[journald.Evidence](config(dirA, tokenB)); err == nil {
		cross.Close()
		t.Fatal("accepted another workspace credential for buffered records")
	}
	sA = open(dirA, tokenA)
	state.Store(dropAcknowledgement)
	forward(sA, 0, true)
	if count(a) != 8 || sA.Pending() != 1 || count(b) != 0 {
		t.Fatal("intake did not durably accept the first batch before the lost acknowledgement")
	}
	state.Store(online)
	for _, spool := range []*durablespool.Spool[journald.Evidence]{sA, sB} {
		forward(spool, 8, false)
		collect(spool, 3)
		forward(spool, 3, false)
		collect(spool, 0)
	}
	sA.Close()
	sA = open(dirA, tokenA)
	collect(sA, 0)
	if count(a) != 11 || count(b) != 11 {
		t.Fatal("journal replay lost or duplicated events")
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{a, b} {
		if n, err := app.db.process(ctx, tenant, rules); err != nil || n != 11 {
			t.Fatalf("detection processed %d, want 11: %v", n, err)
		}
		err := app.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			var alerts, withEvidence int
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE e.normalized->>'actor'='alice'
				AND convert_from(e.raw,'UTF8') LIKE '%__CURSOR%')
				FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id)=(e.tenant,e.id)
				WHERE e.source='journald'`).Scan(&alerts, &withEvidence); err != nil {
				return err
			}
			if alerts != 10 || withEvidence != 10 {
				return fmt.Errorf("expected ten scoped SSH alerts with raw journal evidence, got %d (%d with evidence)", alerts, withEvidence)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
