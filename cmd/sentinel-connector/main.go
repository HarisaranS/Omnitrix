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
	"github.com/HarisaranS/Omnitrix/internal/sentinel"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func run() error {
	tenant, id, workspace, dir := os.Getenv("SENTINEL_TENANT_ID"), os.Getenv("SENTINEL_CLIENT_ID"), os.Getenv("SENTINEL_WORKSPACE_RESOURCE_ID"), os.Getenv("SENTINEL_STATE_DIR")
	secret, err := collector.Secret("SENTINEL_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !sentinel.UUID.MatchString(tenant) || !sentinel.UUID.MatchString(id) ||
		!sentinel.ValidWorkspace(workspace) || dir == "" || secret == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Sentinel app credentials, ARM workspace, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const arm = "https://management.azure.com"
	newAPI := func(audience string) *http.Client {
		cfg := clientcredentials.Config{ClientID: id, ClientSecret: secret, TokenURL: "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token",
			Scopes: []string{audience + "/.default"}, AuthStyle: oauth2.AuthStyleInParams}
		api := cfg.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
		api.Timeout, api.CheckRedirect = client.Timeout, client.CheckRedirect
		return api
	}
	mode := os.Getenv("SENTINEL_FEED")
	origin, _ := url.Parse(arm)
	c := sentinel.Connector{API: newAPI(arm), Intake: client, Origin: origin, IntakeURL: target, Workspace: workspace, Token: token}
	switch mode {
	case "", "incidents":
		return sentinel.Collect(ctx, c, dir, time.Now())
	case "alerts":
		logs, _ := url.Parse("https://api.loganalytics.azure.com")
		return sentinel.CollectAlerts(ctx, sentinel.AlertConnector{Connector: c, LogsAPI: newAPI("https://api.loganalytics.io"), LogsOrigin: logs}, dir, time.Now())
	default:
		return errors.New("SENTINEL_FEED must be incidents or alerts")
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
