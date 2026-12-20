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
	"github.com/HarisaranS/Omnitrix/internal/oktalog"
)

func run() error {
	org, dir := os.Getenv("OKTA_ORG_HOST"), os.Getenv("OKTA_STATE_DIR")
	apiToken, err := collector.Secret("OKTA_API_TOKEN")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !oktalog.ValidOrg(org) || dir == "" || len(apiToken) < 16 || len(apiToken) > 1024 || len(token) < 32 || len(token) > 256 {
		return errors.New("configure the Okta org hostname, API token, state directory and HTTPS intake credential")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return oktalog.Collect(ctx, oktalog.Connector{API: client, Intake: client, Origin: &url.URL{Scheme: "https", Host: org},
		IntakeURL: target, Token: token, APIToken: apiToken}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
