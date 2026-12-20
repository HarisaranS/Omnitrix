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
	"github.com/HarisaranS/Omnitrix/internal/defender"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func run() error {
	tenant, clientID, state := os.Getenv("DEFENDER_TENANT_ID"), os.Getenv("DEFENDER_CLIENT_ID"), os.Getenv("DEFENDER_CHECKPOINT_FILE")
	secret, err := collector.Secret("DEFENDER_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.EscapedPath() != "/api/v1/ingest/events" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" ||
		!defender.TenantID.MatchString(tenant) || !defender.TenantID.MatchString(clientID) || secret == "" || len(token) < 32 || len(token) > 256 || state == "" {
		return errors.New("configure Defender tenant, client credentials, collector token, HTTPS intake URL and checkpoint")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	credentials := clientcredentials.Config{ClientID: clientID, ClientSecret: secret,
		TokenURL: "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token",
		Scopes:   []string{"https://graph.microsoft.com/.default"}, AuthStyle: oauth2.AuthStyleInParams}
	graph := credentials.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	graph.Timeout, graph.CheckRedirect = client.Timeout, client.CheckRedirect
	endpoint, _ := url.Parse("https://graph.microsoft.com/v1.0/security/alerts_v2")
	return defender.CollectWindow(ctx, defender.Connector{Graph: graph, Intake: client, Endpoint: endpoint, IntakeURL: target,
		Tenant: tenant, IntakeToken: token}, state, time.Now())
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
