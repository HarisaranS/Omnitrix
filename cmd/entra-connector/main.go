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
	"github.com/HarisaranS/Omnitrix/internal/entra"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

var tenantID = regexp.MustCompile(`^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)

func run() error {
	tenant := os.Getenv("ENTRA_TENANT_ID")
	clientID := os.Getenv("ENTRA_CLIENT_ID")
	secret, err := collector.Secret("ENTRA_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	state := os.Getenv("ENTRA_CHECKPOINT_FILE")
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.Path != "/api/v1/ingest/events" || target.RawQuery != "" || target.Fragment != "" ||
		!tenantID.MatchString(tenant) || !tenantID.MatchString(clientID) || secret == "" || len(token) < 32 || state == "" {
		return errors.New("configure Entra tenant, client credentials, collector token, HTTPS intake URL and checkpoint")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	transport := http.DefaultTransport
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	credentials := clientcredentials.Config{
		ClientID: clientID, ClientSecret: secret,
		TokenURL: "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token",
		Scopes:   []string{"https://graph.microsoft.com/.default"}, AuthStyle: oauth2.AuthStyleInParams,
	}
	graph := credentials.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	graph.CheckRedirect = client.CheckRedirect
	graph.Timeout = client.Timeout
	endpoint, _ := url.Parse("https://graph.microsoft.com/v1.0/auditLogs/signIns")
	return entra.CollectWindow(ctx, entra.Connector{
		Graph: graph, Intake: client, Endpoint: endpoint, IntakeURL: target.String(), IntakeToken: token,
	}, state, time.Now())
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
