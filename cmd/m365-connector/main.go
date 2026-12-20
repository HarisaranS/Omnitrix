package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/m365"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func run() error {
	tenant, clientID, publisher := strings.ToLower(os.Getenv("M365_TENANT_ID")), os.Getenv("M365_CLIENT_ID"), os.Getenv("M365_PUBLISHER_ID")
	feed, dir := os.Getenv("M365_CONTENT_TYPE"), os.Getenv("M365_STATE_DIR")
	secret, err := collector.Secret("M365_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !m365.ID.MatchString(tenant) ||
		!m365.ID.MatchString(clientID) || !m365.ID.MatchString(publisher) || !m365.Supported(feed) || dir == "" || secret == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Microsoft 365 tenant, publisher, app credentials, content type, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const origin = "https://manage.office.com"
	config := clientcredentials.Config{ClientID: clientID, ClientSecret: secret, TokenURL: "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token", Scopes: []string{origin + "/.default"}, AuthStyle: oauth2.AuthStyleInParams}
	api := config.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	api.Timeout, api.CheckRedirect = client.Timeout, client.CheckRedirect
	base, _ := url.Parse(origin)
	return m365.Collect(ctx, m365.Connector{API: api, Intake: client, Origin: base, IntakeURL: target, Tenant: tenant, Publisher: publisher, Feed: feed, Token: token}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
