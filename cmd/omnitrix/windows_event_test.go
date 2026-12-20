package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/windowsevent"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWindowsEventOutage(t *testing.T) {
	dsn := os.Getenv("OMNITRIX_TEST_DATABASE")
	if dsn == "" {
		t.Skip("set OMNITRIX_TEST_DATABASE to exercise Windows event intake and detection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	now := time.Now().UnixNano()
	a, b := fmt.Sprintf("windows-a-%d", now), fmt.Sprintf("windows-b-%d", now)
	const tokenA = "windows-collector-tenant-a-test-fixture"
	const tokenB = "windows-collector-tenant-b-test-fixture"
	app := server{db: store{pool}, config: configuration{
		Tenants: []string{a, b},
		byDigest: map[[sha256.Size]byte]collector{
			sha256.Sum256([]byte(tokenA)): {Tenant: a, Source: "windows"},
			sha256.Sum256([]byte(tokenB)): {Tenant: b, Source: "windows"},
		},
	}}
	routes := app.routes(http.NotFoundHandler())
	type phase int32
	// The HTTP fault switches happen only between completed requests.
	const (
		offline phase = iota
		loseAck
		online
	)
	var mode atomic.Int32
	mode.Store(int32(offline))
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch phase(mode.Load()) {
		case online:
			routes.ServeHTTP(w, r)
			return
		case loseAck:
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
	defer tlsServer.Close()
	target := tlsServer.URL + "/api/v1/ingest/events"
	dirA, dirB := t.TempDir(), t.TempDir()
	open := func(dir, token string) *windowsevent.Spool {
		t.Helper()
		s, err := windowsevent.Open(dir, target, token, "windows-fixture", 2)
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
	xmlFixture := func(id int, account string) string {
		return fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
			<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID>
			<TimeCreated SystemTime="2026-01-01T06:11:12.1234567Z"/><EventRecordID>%d</EventRecordID>
			<Channel>Security</Channel><Computer>workstation.example</Computer></System>
			<EventData><Data Name="TargetUserName">%s</Data><Data Name="TargetDomainName">LAB</Data>
			<Data Name="IpAddress">192.0.2.2</Data></EventData></Event>`, id, account)
	}
	reader := func(account string, total int) windowsevent.Reader {
		return func(ctx context.Context, cursor windowsevent.Cursor, host string) ([]windowsevent.Observation, error) {
			after := 0
			if cursor.Bookmark != "" {
				var err error
				after, err = strconv.Atoi(cursor.Bookmark)
				if err != nil || !strings.HasPrefix(cursor.EventID, "win4625-") {
					return nil, errors.New("invalid fixture bookmark")
				}
			}
			var items []windowsevent.Observation
			for id := after + 1; id <= min(total, after+2); id++ {
				items = append(items, windowsevent.Observation{XML: xmlFixture(id, account), Bookmark: strconv.Itoa(id)})
			}
			return items, nil
		}
	}
	count := func(tenant string) int {
		t.Helper()
		var n int
		err := app.db.transaction(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM omnitrix.events WHERE source='windows'`).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	enqueue := func(spool *windowsevent.Spool, read windowsevent.Reader, expected int) {
		t.Helper()
		n, err := spool.Collect(ctx, read)
		if err != nil || n != expected {
			t.Fatalf("collected %d, expected %d: %v", n, expected, err)
		}
	}
	forward := func(spool *windowsevent.Spool, expected int, disconnect bool) {
		t.Helper()
		n, err := spool.Forward(ctx, tlsServer.Client())
		var delivery windowsevent.DeliveryError
		if n != expected || (disconnect && !errors.As(err, &delivery)) || (!disconnect && err != nil) {
			t.Fatalf("forwarded %d, expected %d, disconnect=%t: %v", n, expected, disconnect, err)
		}
	}

	readA, readB := reader("alice", 5), reader("bob", 2)
	enqueue(sA, readA, 2)
	forward(sA, 0, true)
	enqueue(sA, readA, 2)
	enqueue(sA, readA, 0) // one event remains in the local Security log fixture.
	enqueue(sB, readB, 2)
	forward(sB, 0, true)
	if count(a) != 0 || count(b) != 0 {
		t.Fatal("events reached intake during the outage")
	}
	sA.Close()
	sA = nil
	if other, err := windowsevent.Open(dirA, target, tokenB, "windows-fixture", 2); err == nil {
		other.Close()
		t.Fatal("outstanding batches accepted another workspace's credential")
	}
	sA = open(dirA, tokenA)
	if sA.Pending() != 2 {
		t.Fatal("restart lost pending Windows batches")
	}
	mode.Store(int32(loseAck))
	forward(sA, 0, true)
	if count(a) != 2 || sA.Pending() != 2 {
		t.Fatal("lost response should leave the committed batch queued")
	}
	mode.Store(int32(online))
	forward(sA, 2, false)
	enqueue(sA, readA, 1)
	forward(sA, 2, false)
	forward(sA, 1, false)
	forward(sB, 2, false)
	enqueue(sA, readA, 0)
	if sA.Pending() != 0 || sB.Pending() != 0 || count(a) != 5 || count(b) != 2 {
		t.Fatal("recovery lost or duplicated Windows events")
	}
	sA.Close()
	sA = open(dirA, tokenA)
	enqueue(sA, readA, 0) // acknowledged bookmark survives the next process restart.
	rules, err := loadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		tenant, account string
		count           int
	}{{a, "alice", 5}, {b, "bob", 2}} {
		if n, err := app.db.process(ctx, fixture.tenant, rules); err != nil || n != fixture.count {
			t.Fatalf("detection processed %d, want %d: %v", n, fixture.count, err)
		}
		err := app.db.transaction(ctx, fixture.tenant, func(tx pgx.Tx) error {
			var total, matching int
			if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE e.normalized->>'actor'=$1
				AND convert_from(e.raw,'UTF8') LIKE '%TargetUserName%')
				FROM omnitrix.alerts a JOIN omnitrix.events e ON (a.tenant,a.event_id)=(e.tenant,e.id)
				WHERE e.source='windows'`, "LAB\\"+fixture.account).Scan(&total, &matching); err != nil {
				return err
			}
			if total != fixture.count || matching != total {
				return fmt.Errorf("expected %d scoped Windows alerts with raw evidence, got %d (%d matched)", fixture.count, total, matching)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
