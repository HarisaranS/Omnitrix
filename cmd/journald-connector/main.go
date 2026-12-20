package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"github.com/HarisaranS/Omnitrix/internal/durablespool"
	"github.com/HarisaranS/Omnitrix/internal/journald"
)

func run(ctx context.Context) error {
	token, err := collector.Secret("OMNITRIX_COLLECTOR_TOKEN")
	if err != nil {
		return err
	}
	target, err := url.Parse(os.Getenv("OMNITRIX_INGEST_URL"))
	host, path := os.Getenv("JOURNALD_HOST_ID"), os.Getenv("JOURNALD_SPOOL_DIR")
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.EscapedPath() != "/api/v1/ingest/events" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" ||
		len(token) < 32 || len(token) > 256 || path == "" {
		return errors.New("configure HTTPS intake, a collector credential, a unique journald host ID and spool directory")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("journald spool must be an existing private directory")
	}
	capacity := 256
	if setting := os.Getenv("JOURNALD_SPOOL_BATCHES"); setting != "" {
		capacity, err = strconv.Atoi(setting)
		if err != nil || capacity < 1 || capacity > 4096 {
			return errors.New("JOURNALD_SPOOL_BATCHES must be between 1 and 4096")
		}
	}
	binary, err := exec.LookPath("journalctl")
	if err != nil {
		return errors.New("journalctl is required on the connector host")
	}
	directory := os.Getenv("JOURNALD_DIRECTORY")
	if directory != "" {
		if !filepath.IsAbs(directory) {
			return errors.New("JOURNALD_DIRECTORY must be an absolute path")
		}
		directory, err = filepath.EvalSymlinks(directory)
		if err != nil {
			return errors.New("cannot resolve JOURNALD_DIRECTORY")
		}
	}
	reader := journald.Journal{Binary: binary, Directory: directory}
	spool, err := durablespool.Open[journald.Evidence](durablespool.Config{
		Path: path, Target: target.String(), Token: token, Host: host,
		IDPrefix: journald.IDPrefix, Stream: "journald-ssh:" + directory, MaxBatches: capacity,
	})
	if err != nil {
		return err
	}
	defer spool.Close()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return spool.Run(ctx, client, reader.Read, "journald")
}

func main() {
	if runtime.GOOS != "linux" {
		log.Fatal("the journald connector requires Linux")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("journald connector starting")
	if err := run(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
