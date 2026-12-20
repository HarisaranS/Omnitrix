package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/windowsevent"
)

func run(ctx context.Context) error {
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	host, path := os.Getenv("WINDOWS_EVENT_HOST_ID"), os.Getenv("WINDOWS_EVENT_SPOOL_DIR")
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.EscapedPath() != "/api/v1/ingest/events" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" ||
		len(token) < 32 || len(token) > 256 || path == "" {
		return errors.New("configure HTTPS intake, a collector credential, a unique Windows host ID and spool directory")
	}
	capacity := 128
	if setting := os.Getenv("WINDOWS_EVENT_SPOOL_BATCHES"); setting != "" {
		capacity, err = strconv.Atoi(setting)
		if err != nil || capacity < 1 || capacity > 4096 {
			return errors.New("WINDOWS_EVENT_SPOOL_BATCHES must be between 1 and 4096")
		}
	}
	spool, err := windowsevent.Open(path, target.String(), token, host, capacity)
	if err != nil {
		return err
	}
	defer spool.Close()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	var nextSend, nextRead time.Time
	backoff := time.Second
	for ctx.Err() == nil {
		var delivered, collected int
		if !time.Now().Before(nextSend) {
			delivered, err = spool.Forward(ctx, client)
			if err != nil {
				var delivery windowsevent.DeliveryError
				if !errors.As(err, &delivery) {
					return err
				}
				slog.Warn("Windows intake unavailable; keeping queued records", "error", delivery, "pending_batches", spool.Pending())
				nextSend = time.Now().Add(backoff)
				backoff = min(30*time.Second, backoff*2)
			} else if delivered > 0 {
				if backoff > time.Second {
					slog.Info("Windows event forwarding recovered")
				}
				backoff = time.Second
			}
		}
		if !time.Now().Before(nextRead) {
			collected, err = spool.Collect(ctx, windowsevent.ReadSecurity)
			if err != nil {
				var read windowsevent.ReadError
				if !errors.As(err, &read) {
					return err
				}
				slog.Warn("Windows Security channel read failed; retaining bookmark", "error", read)
				nextRead = time.Now().Add(30 * time.Second)
			}
		}
		if delivered == 0 && collected == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
	return ctx.Err()
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
