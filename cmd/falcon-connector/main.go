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
	"github.com/HarisaranS/Omnitrix/internal/falcon"
)

func run() error {
	cid, id, dir := os.Getenv("FALCON_CID"), os.Getenv("FALCON_CLIENT_ID"), os.Getenv("FALCON_STATE_DIR")
	origin, ok := falcon.Region(os.Getenv("FALCON_REGION"))
	secret, err := collector.Secret("FALCON_CLIENT_SECRET")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !ok || !falcon.CID.MatchString(cid) || id == "" || dir == "" || secret == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Falcon region, API credentials, customer ID, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api := falcon.APIClient(ctx, client, origin, id, secret)
	return falcon.Collect(ctx, falcon.Connector{API: api, Intake: client, Origin: origin, IntakeURL: target, CID: cid, Token: token}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
