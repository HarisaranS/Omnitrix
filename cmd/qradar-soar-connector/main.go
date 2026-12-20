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
	"github.com/HarisaranS/Omnitrix/internal/qradarsoar"
)

func run() error {
	org, key, dir := os.Getenv("QRADAR_SOAR_ORG_ID"), os.Getenv("QRADAR_SOAR_API_KEY_ID"), os.Getenv("QRADAR_SOAR_STATE_DIR")
	origin, ok := qradarsoar.Origin(os.Getenv("QRADAR_SOAR_API_URL"))
	secret, err := collector.Secret("QRADAR_SOAR_API_KEY_SECRET")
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
		dir == "" || key == "" || strings.Contains(key, ":") || secret == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure QRadar SOAR HTTPS origin, organization ID, API key, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return qradarsoar.Collect(ctx, qradarsoar.Connector{API: client, Intake: client, Origin: origin, IntakeURL: target,
		Account: origin.Host + ":" + org, KeyID: key, Secret: secret, IntakeToken: token}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
