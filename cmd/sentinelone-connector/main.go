package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/sentinelone"
)

func run() error {
	accountID, dir := os.Getenv("SENTINELONE_ACCOUNT_ID"), os.Getenv("SENTINELONE_STATE_DIR")
	origin, ok := sentinelone.Console(os.Getenv("SENTINELONE_CONSOLE_URL"))
	apiToken, err := collector.Secret("SENTINELONE_API_TOKEN")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !ok || !sentinelone.ID.MatchString(accountID) ||
		dir == "" || apiToken == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure SentinelOne console, API token, account ID, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := sentinelone.Connector{API: client, Intake: client, Origin: origin, IntakeURL: target,
		AccountID: accountID, APIToken: apiToken, IntakeToken: token}
	switch os.Getenv("SENTINELONE_FEED") {
	case "", "threats":
		return sentinelone.Collect(ctx, c, dir, time.Now())
	case "cloud":
		return sentinelone.CollectCloud(ctx, c, os.Getenv("SENTINELONE_SITE_ID"), dir, time.Now())
	default:
		return errors.New("SENTINELONE_FEED must be threats or cloud")
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
