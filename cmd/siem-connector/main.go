package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/siem"
)

var savedSearch = regexp.MustCompile(`^[A-Za-z0-9_. -]{1,128}$`)

func run() error {
	mode, search, user, dir := os.Getenv("SIEM_PROVIDER"), os.Getenv("SIEM_SAVED_SEARCH"), os.Getenv("SIEM_USERNAME"), os.Getenv("SIEM_STATE_DIR")
	secret, err := collector.Secret("SIEM_PROVIDER_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	validURL := func(u *url.URL) bool {
		return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
	}
	origin, err := url.Parse(os.Getenv("SIEM_PROVIDER_ORIGIN"))
	if err != nil || !validURL(origin) || (origin.EscapedPath() != "" && origin.EscapedPath() != "/") {
		return errors.New("configure a valid HTTPS SIEM origin")
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || !validURL(target) || target.EscapedPath() != "/api/v1/ingest/events" || dir == "" || secret == "" || len(token) < 32 || len(token) > 256 ||
		(mode != "splunk" && mode != "wazuh") || (mode == "splunk" && !savedSearch.MatchString(search)) || (mode == "wazuh" && user == "") {
		return errors.New("configure the provider, credentials, saved search or username, HTTPS intake, and spool directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin.Path = ""
	return siem.Collect(ctx, siem.Pull{Mode: mode, Search: search, User: user, Secret: secret, Token: token, Origin: origin, IntakeURL: target, Client: client}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
