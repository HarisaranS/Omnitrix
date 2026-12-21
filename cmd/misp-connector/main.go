package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/misp"
	"github.com/HarisaranS/Omnitrix/internal/threatintel"
)

func endpoint(value string) (*url.URL, bool) {
	u, err := url.Parse(value)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func run() error {
	key, err := collector.Secret("MISP_API_KEY")
	if err != nil {
		return err
	}
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	source, sourceOK := endpoint(os.Getenv("MISP_URL"))
	target, targetOK := endpoint(os.Getenv("OMNITRIX_MISP_URL"))
	tag, dir := strings.TrimSpace(os.Getenv("MISP_TAG")), os.Getenv("MISP_STATE_DIR")
	if !sourceOK || !targetOK || target.EscapedPath() != threatintel.MISPSnapshotPath ||
		key == "" || len(key) > 256 || strings.ContainsFunc(key, unicode.IsSpace) || strings.ContainsFunc(key, unicode.IsControl) ||
		len(token) < 32 || len(token) > 256 || tag == "" || len(tag) > 128 || strings.HasPrefix(tag, "!") ||
		strings.ContainsAny(tag, "*%") || strings.ContainsFunc(tag, unicode.IsControl) || dir == "" {
		return errors.New("configure HTTPS MISP and Omnitrix snapshot URLs, a curated MISP tag, credentials and state directory")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := misp.Connector{API: client, MISP: source, Omnitrix: target, APIKey: key, Token: token, Tag: tag, StateDirectory: dir}
	return c.Sync(ctx, time.Now())
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
