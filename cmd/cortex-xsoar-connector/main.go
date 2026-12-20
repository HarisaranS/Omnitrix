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
	"github.com/HarisaranS/Omnitrix/internal/cortexxsoar"
)

func run() error {
	keyID, dir := os.Getenv("CORTEX_XSOAR_API_KEY_ID"), os.Getenv("CORTEX_XSOAR_STATE_DIR")
	origin, ok := cortexxsoar.Origin(os.Getenv("CORTEX_XSOAR_API_URL"))
	apiKey, err := collector.Secret("CORTEX_XSOAR_API_KEY")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !ok || !cortexxsoar.KeyID.MatchString(keyID) ||
		dir == "" || apiKey == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Cortex XSOAR API origin, standard API key and ID, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return cortexxsoar.Collect(ctx, cortexxsoar.Connector{API: client, Intake: client, Origin: origin, IntakeURL: target,
		APIKeyID: keyID, APIKey: apiKey, IntakeToken: token, Account: os.Getenv("CORTEX_XSOAR_ACCOUNT")}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
