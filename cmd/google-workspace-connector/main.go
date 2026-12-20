package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/workspaceaudit"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

func run() error {
	subject, customer, app, dir := os.Getenv("GWS_DELEGATED_SUBJECT"), os.Getenv("GWS_CUSTOMER_ID"), os.Getenv("GWS_APPLICATION"), os.Getenv("GWS_STATE_DIR")
	address, emailErr := mail.ParseAddress(subject)
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.EscapedPath() != "/api/v1/ingest/events" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || emailErr != nil || address.Address != subject || !workspaceaudit.CustomerID.MatchString(customer) ||
		!workspaceaudit.Supported(app) || dir == "" || len(token) < 32 || len(token) > 256 {
		return errors.New("configure Google Workspace customer, delegated subject, application, state directory and HTTPS intake")
	}
	f, err := os.Open(os.Getenv("GWS_SERVICE_ACCOUNT_FILE"))
	if err != nil {
		return errors.New("cannot open Google Workspace service account file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32769))
	var key struct {
		Type       string
		Email      string `json:"client_email"`
		PrivateKey string `json:"private_key"`
		KeyID      string `json:"private_key_id"`
	}
	if err != nil || len(data) > 32768 || json.Unmarshal(data, &key) != nil || key.Type != "service_account" || key.Email == "" || key.PrivateKey == "" {
		return errors.New("invalid Google Workspace service account file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	config := jwt.Config{Email: key.Email, PrivateKey: []byte(key.PrivateKey), PrivateKeyID: key.KeyID, Subject: subject,
		TokenURL: "https://oauth2.googleapis.com/token", Scopes: []string{"https://www.googleapis.com/auth/admin.reports.audit.readonly"}}
	api := config.Client(context.WithValue(ctx, oauth2.HTTPClient, client))
	api.Timeout, api.CheckRedirect = client.Timeout, client.CheckRedirect
	origin, _ := url.Parse("https://admin.googleapis.com")
	return workspaceaudit.Collect(ctx, workspaceaudit.Connector{API: api, Intake: client, Origin: origin, IntakeURL: target, Customer: customer, App: app, Token: token}, dir, time.Now())
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
