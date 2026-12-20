package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/sysloggateway"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSyslogGatewayOutage(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE to exercise real intake and detection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	now := time.Now().UnixNano()
	a, b := fmt.Sprintf("syslog-a-%d", now), fmt.Sprintf("syslog-b-%d", now)
	const tokenA = "syslog-gateway-source-a-test-token"
	const tokenB = "syslog-gateway-source-b-test-token"
	app := server{db: store{pool}, config: configuration{
		Tenants: []string{a, b},
		byDigest: map[[sha256.Size]byte]collector{
			sha256.Sum256([]byte(tokenA)): {Tenant: a, Source: "syslog-edge"},
			sha256.Sum256([]byte(tokenB)): {Tenant: b, Source: "syslog-edge"},
		},
	}}
	routes := app.routes(http.NotFoundHandler())
	var outage atomic.Bool
	var dropped atomic.Bool
	var unavailableRequests atomic.Int32
	outage.Store(true)
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down := outage.Load()
		loseAck := !down && r.Header.Get("Authorization") == "Bearer "+tokenA && dropped.CompareAndSwap(false, true)
		if !down && !loseAck {
			routes.ServeHTTP(w, r)
			return
		}
		if loseAck {
			result := httptest.NewRecorder()
			routes.ServeHTTP(result, r)
			if result.Code != http.StatusOK {
				t.Errorf("intake failed before dropping acknowledgement: %d", result.Code)
			}
		} else {
			unavailableRequests.Add(1)
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer tlsServer.Close()
	target := tlsServer.URL + "/api/v1/ingest/events"

	start := func(dir, token string) (string, func()) {
		t.Helper()
		spool, err := sysloggateway.OpenSpool(dir, target, token, 1<<20, 32)
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			spool.Close()
			t.Fatal(err)
		}
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- spool.Run(runCtx, listener, tlsServer.Client()) }()
		return listener.Addr().String(), func() {
			stop()
			if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
				t.Errorf("gateway stopped: %v", err)
			}
			spool.Close()
		}
	}
	send := func(address, content string, n int) {
		t.Helper()
		dialer := net.Dialer{}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		wire := fmt.Sprintf("%d %s", len(content), content)
		for range n {
			if _, err := fmt.Fprint(conn, wire); err != nil {
				t.Fatal(err)
			}
		}
	}
	wait := func(label string, check func() bool) {
		t.Helper()
		for !check() {
			select {
			case <-ctx.Done():
				t.Fatalf("timed out waiting for %s", label)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	pending := func(dir string) int {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".json") {
				n++
			}
		}
		return n
	}
	count := func(tenant string) int {
		t.Helper()
		var n int
		err := app.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.events WHERE tenant=$1 AND source='syslog-edge'`, tenant).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	dirA, dirB := t.TempDir(), t.TempDir()
	for _, dir := range []string{dirA, dirB} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	addressA, stopA := start(dirA, tokenA)
	defer func() {
		if stopA != nil {
			stopA()
		}
	}()
	addressB, stopB := start(dirB, tokenB)
	defer stopB()
	const ssh = "<86>1 2026-01-01T00:00:00Z host sshd 123 - - Failed password for demo from 192.0.2.2 port 22 ssh2"
	const generic = "<14>1 - host fixture - - [meta@32473 text=\"a\\]b\"] message with\na line break"
	send(addressA, ssh, 3) // Identical input is three distinct observations.
	send(addressA, generic, 1)
	send(addressB, ssh, 2)
	const fortigate = "<14>1 - firewall fortigate - - - "
	const denyA = `logid="0000000013" type="traffic" subtype="forward" srcip=192.0.2.10 srcport=45000 dstip=198.51.100.10 dstport=443 proto=6 action="deny" policyid=0`
	const denyB = `logid="0001000014" type="traffic" subtype="local" srcip=2001:db8::10 dstip=2001:db8::20 proto=58 action="deny" policyid=1`
	send(addressA, fortigate+denyA, 2)
	send(addressA, fortigate+strings.Replace(denyA, `action="deny"`, `action="accept"`, 1), 1)
	send(addressA, fortigate+denyA+` action="accept"`, 1)
	send(addressB, fortigate+denyB, 1)
	send(addressB, fortigate+strings.Replace(denyB, `action="deny"`, `action="close"`, 1), 1)
	send(addressB, strings.Replace(fortigate, " fortigate ", " fixture ", 1)+denyB, 1)
	const named = "<30>1 - resolver named - - - "
	const dnsA = "client @0x1234 192.0.2.30#53200 (Blocked-A.Example.): rpz QNAME NXDOMAIN rewrite Blocked-A.Example./AAAA/IN via blocked-a.example.policy"
	const dnsB = "client @0x1234 2001:db8::30#53201 (blocked-b.example): rpz QNAME DROP rewrite blocked-b.example/A/IN via blocked-b.example.policy"
	send(addressA, named+dnsA, 2)
	send(addressA, named+"client @0x1234 192.0.2.30#53200 (missing.example): query failed (NXDOMAIN)", 1)
	send(addressB, named+dnsB, 1)
	send(addressB, named+strings.Replace(dnsB, " DROP ", " PASSTHRU ", 1), 1)
	send(addressB, named+strings.Replace(dnsB, "#53201", "#99999", 1), 1)
	const fortimail = "<30>1 - mx fortimail - - - "
	const mailA = `type=statistics session_id="mail-a" classifier="0x33" disposition="0x04"`
	const mailB = `type=statistics session_id="mail-b" classifier="0x33" disposition="0x4"`
	send(addressA, fortimail+mailA, 2)
	send(addressA, fortimail+strings.Replace(mailA, "0x04", "0x80000", 1), 1)
	send(addressB, fortimail+mailB, 1)
	send(addressB, fortimail+strings.Replace(mailB, "0x33", "0x17", 1), 1)
	send(addressB, fortimail+mailB+` disposition="0x80000"`, 1)
	for i, profile := range []struct{ app, vendor string }{
		{"cortex-xdr", "Palo Alto Networks"}, {"sentinelone", "SentinelOne"}, {"crowdstrike", "CrowdStrike"}, {"pan-os", "Palo Alto Networks"},
		{"checkpoint", "Check Point"}, {"trendmicro-deep-security", "Trend Micro"}, {"trendmicro-apex-one", "Trend Micro"}, {"zscaler", "Zscaler"},
	} {
		address := addressA
		if i >= 4 {
			address = addressB
		}
		send(address, fmt.Sprintf("<14>1 - relay %s - - - CEF:0|%s|Fixture|1|alert|Observed event|7|src=192.0.2.4",
			profile.app, profile.vendor), 1)
	}
	wait("both disk queues with the upstream connection down", func() bool {
		return pending(dirA) == 18 && pending(dirB) == 15 && unavailableRequests.Load() > 0
	})
	if count(a) != 0 || count(b) != 0 {
		t.Fatal("events reached the database during outage")
	}
	stopA()
	stopA = nil
	if other, err := sysloggateway.OpenSpool(dirA, target, tokenB, 1<<20, 32); err == nil {
		other.Close()
		t.Fatal("pending events must never be sent with another workspace credential")
	}
	_, stopA = start(dirA, tokenA)
	outage.Store(false)
	wait("durably acknowledged queues", func() bool { return pending(dirA) == 0 && pending(dirB) == 0 })
	if !dropped.Load() || count(a) != 18 || count(b) != 15 {
		t.Fatal("recovery must survive a lost acknowledgement without loss or duplication")
	}
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		tenant, sourceIP, query, session string
		events, ssh, denied, dns, email  int
	}{{a, "192.0.2.10", "blocked-a.example", "mail-a", 18, 3, 2, 2, 2},
		{b, "2001:db8::10", "blocked-b.example", "mail-b", 15, 2, 1, 1, 1}} {
		n, err := app.db.process(ctx, fixture.tenant, rules)
		if err != nil || n != fixture.events {
			t.Fatalf("processed %d, expected %d: %v", n, fixture.events, err)
		}
		err = app.db.transaction(ctx, fixture.tenant, func(tx pgx.Tx) error {
			var cefProfiles int
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT normalized->'cef'->>'profile') FROM omnitrix.events
				WHERE source='syslog-edge' AND normalized ? 'cef'`).Scan(&cefProfiles); err != nil {
				return err
			}
			if cefProfiles != 4 {
				return fmt.Errorf("expected four tenant-scoped CEF forwarding profiles, got %d", cefProfiles)
			}
			var total, ssh, denied, dns, email int
			if err := tx.QueryRow(ctx, `SELECT count(*),
				count(*) FILTER (WHERE a.title='Failed sign-in' AND e.normalized->>'actor'='demo'),
				count(*) FILTER (WHERE a.title='Firewall traffic denied' AND e.normalized->'firewall'->>'src_ip'=$1
					AND e.normalized->'firewall'->>'action'='deny' AND convert_from(e.raw,'UTF8') LIKE '%fortigate%'),
				count(*) FILTER (WHERE a.title='DNS query blocked' AND e.normalized->'dns'->>'query'=$2
					AND convert_from(e.raw,'UTF8') LIKE '%rpz QNAME%'),
				count(*) FILTER (WHERE a.title='Phishing email blocked' AND e.normalized->'email_gateway'->>'session_id'=$3
					AND convert_from(e.raw,'UTF8') LIKE '%fortimail%')
				FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id)=(e.tenant,e.id)
				WHERE e.source='syslog-edge'`, fixture.sourceIP, fixture.query, fixture.session).Scan(&total, &ssh, &denied, &dns, &email); err != nil {
				return err
			}
			if total != fixture.ssh+fixture.denied+fixture.dns+fixture.email || ssh != fixture.ssh || denied != fixture.denied || dns != fixture.dns || email != fixture.email {
				return fmt.Errorf("unexpected alerts: %d total, %d SSH, %d firewall, %d DNS and %d email; expected %d SSH, %d firewall, %d DNS and %d email",
					total, ssh, denied, dns, email, fixture.ssh, fixture.denied, fixture.dns, fixture.email)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
