package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/sysloggateway"
)

func limit(name string, fallback, low, high int64) (int64, error) {
	if value := os.Getenv(name); value != "" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < low || n > high {
			return 0, errors.New("invalid " + name)
		}
		return n, nil
	}
	return fallback, nil
}

func listen() (net.Listener, error) {
	address := os.Getenv("SYSLOG_LISTEN")
	if address == "" {
		address = "127.0.0.1:1514"
	}
	local, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, errors.New("SYSLOG_LISTEN must be an IP address and port")
	}
	certFile, keyFile, caFile := os.Getenv("SYSLOG_TLS_CERT_FILE"), os.Getenv("SYSLOG_TLS_KEY_FILE"), os.Getenv("SYSLOG_CLIENT_CA_FILE")
	if certFile == "" && keyFile == "" && caFile == "" && local.Addr().IsLoopback() {
		return net.Listen("tcp", address)
	}
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("network Syslog listeners require a TLS certificate, key, and client CA")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("cannot load Syslog listener key pair")
	}
	pem, err := os.ReadFile(caFile)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot load Syslog client CA")
	}
	return tls.Listen("tcp", address, &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})
}

func run(ctx context.Context) error {
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	path := os.Getenv("SYSLOG_SPOOL_DIR")
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.EscapedPath() != "/api/v1/ingest/events" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" ||
		len(token) < 32 || len(token) > 256 || path == "" {
		return errors.New("configure a private spool directory, HTTPS intake URL and collector token")
	}
	bytes, err := limit("SYSLOG_SPOOL_BYTES", 256<<20, 1<<20, 16<<30)
	if err != nil {
		return err
	}
	files, err := limit("SYSLOG_SPOOL_RECORDS", 100000, 1, 1000000)
	if err != nil {
		return err
	}
	spool, err := sysloggateway.OpenSpool(path, target.String(), token, bytes, int(files))
	if err != nil {
		return err
	}
	defer spool.Close()
	listener, err := listen()
	if err != nil {
		return err
	}
	slog.Info("syslog gateway started", "listen", listener.Addr().String())
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return spool.Run(ctx, listener, client)
}

func main() {
	if runtime.GOOS != "linux" {
		log.Fatal("the Syslog gateway requires Linux")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
