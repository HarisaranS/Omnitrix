package main

import (
	"context"
	"errors"
	"log"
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
	return spool.Run(ctx, client, windowsevent.ReadSecurity)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
