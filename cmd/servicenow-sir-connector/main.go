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
	"github.com/HarisaranS/Omnitrix/internal/servicenowsir"
)

func run() error {
	domain, key, dir := os.Getenv("SERVICENOW_SIR_DOMAIN_ID"), os.Getenv("SERVICENOW_SIR_CLIENT_ID"), os.Getenv("SERVICENOW_SIR_STATE_DIR")
	origin, ok := servicenowsir.Origin(os.Getenv("SERVICENOW_SIR_API_URL"))
	secret, err := collector.Secret("SERVICENOW_SIR_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !ok ||
		dir == "" || key == "" || secret == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure ServiceNow HTTPS origin, domain ID, OAuth credentials, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return servicenowsir.Collect(ctx, servicenowsir.Connector{API: servicenowsir.APIClient(ctx, client, origin, key, secret), Intake: client, Origin: origin, IntakeURL: target,
		Account: origin.Host + ":" + domain, IntakeToken: token}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
