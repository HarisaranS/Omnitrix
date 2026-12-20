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
	"github.com/HarisaranS/Omnitrix/internal/visionone"
)

func run() error {
	region, dir := os.Getenv("VISION_ONE_REGION"), os.Getenv("VISION_ONE_STATE_DIR")
	account := region + ":" + os.Getenv("VISION_ONE_BUSINESS_ID")
	origin, ok := visionone.Origin(region)
	apiKey, err := collector.Secret("VISION_ONE_API_KEY")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || !ok || !visionone.ValidAccount(account) ||
		dir == "" || apiKey == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Vision One region, business ID, API key, state directory and HTTPS intake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := visionone.Connector{API: client, Intake: client, Origin: origin, IntakeURL: target,
		Account: account, APIKey: apiKey, IntakeToken: token}
	switch os.Getenv("VISION_ONE_FEED") {
	case "", "workbench":
		return visionone.Collect(ctx, c, dir, time.Now())
	case "oat":
		return visionone.CollectOAT(ctx, c, os.Getenv("VISION_ONE_OAT_CUSTOMER_ID"), dir, time.Now())
	default:
		return errors.New("VISION_ONE_FEED must be workbench or oat")
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
