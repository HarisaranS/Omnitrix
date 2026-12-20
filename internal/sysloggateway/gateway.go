package sysloggateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
	"golang.org/x/sync/errgroup"
)

const maxConnections = 32

func (s *Spool) forward(ctx context.Context, client *http.Client) error {
	delay := time.Second
	maxBatch := batchSize
	for {
		items, err := s.next(ctx)
		if err != nil {
			return err
		}
		items = items[:min(maxBatch, len(items))]
		batch := make([]record, 0, len(items))
		for _, item := range items {
			file, err := os.Open(filepath.Join(s.dir.Name(), item.name))
			if err != nil {
				return errors.New("cannot open a queued syslog record")
			}
			data, err := io.ReadAll(io.LimitReader(file, item.size+1))
			file.Close()
			var event record
			id := "syslog-" + strings.TrimSuffix(item.name[20:], ".json")
			if err != nil || int64(len(data)) != item.size || json.Unmarshal(data, &event) != nil ||
				event.ID != id || event.Normalized == nil {
				return errors.New("cannot read a queued syslog record")
			}
			batch = append(batch, event)
		}
		if err := collector.Send(ctx, client, s.target, s.token, batch); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var status collector.HTTPError
			if len(items) > 1 && errors.As(err, &status) && status == http.StatusTooManyRequests {
				maxBatch = max(1, len(items)/2)
				continue
			}
			slog.Warn("syslog forward failed; retaining batch", "records", len(items), "retry_in", delay, "error", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			delay = min(30*time.Second, delay*2)
			continue
		}
		if err := s.acknowledge(items); err != nil {
			return errors.New("cannot remove acknowledged syslog records from spool")
		}
		if delay > time.Second {
			slog.Info("syslog forwarding recovered", "records", len(items))
		}
		delay = time.Second
		maxBatch = min(batchSize, maxBatch+1)
	}
}

func (s *Spool) receive(ctx context.Context, conn net.Conn) error {
	reader := bufio.NewReader(conn)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			return nil
		}
		frame, err := readFrame(reader)
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				slog.Debug("syslog connection closed before a complete frame")
			}
			return nil
		}
		event, err := normalize(frame, time.Now())
		if err != nil {
			slog.Debug("invalid RFC 5424 syslog message ignored")
			continue
		}
		if err := s.enqueue(ctx, event); err != nil {
			return err
		}
	}
}

// Run owns the listener and stops accepting new messages if durable queue I/O fails.
func (s *Spool) Run(ctx context.Context, listener net.Listener, client *http.Client) error {
	group, ctx := errgroup.WithContext(ctx)
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopListener()
	group.Go(func() error { return s.forward(ctx, client) })
	group.Go(func() error {
		slots := make(chan struct{}, maxConnections)
		defer listener.Close()
		for {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			conn, err := listener.Accept()
			if err != nil {
				<-slots
				return err
			}
			group.Go(func() error {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				return s.receive(ctx, conn)
			})
		}
	})
	return group.Wait()
}
