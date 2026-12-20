package durablespool

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// Run alternates forwarding and collection. Failed HTTPS requests back off
// independently from source reads, so the durable queue can fill during outages.
func (s *Spool[T]) Run(ctx context.Context, client *http.Client, read Reader[T], source string) error {
	var nextSend, nextRead time.Time
	backoff := time.Second
	for ctx.Err() == nil {
		var delivered, collected int
		if !time.Now().Before(nextSend) {
			var err error
			delivered, err = s.Forward(ctx, client)
			if err != nil {
				var delivery DeliveryError
				if !errors.As(err, &delivery) {
					return err
				}
				slog.Warn("collector intake unavailable; keeping queued records", "source", source,
					"error", delivery, "pending_batches", s.Pending())
				nextSend = time.Now().Add(backoff)
				backoff = min(30*time.Second, backoff*2)
			} else if delivered > 0 {
				if backoff > time.Second {
					slog.Info("collector forwarding recovered", "source", source)
				}
				backoff = time.Second
			}
		}
		if !time.Now().Before(nextRead) {
			var err error
			collected, err = s.Collect(ctx, read)
			if err != nil {
				var readErr ReadError
				if !errors.As(err, &readErr) {
					return err
				}
				slog.Warn("collector source read failed; keeping cursor", "source", source, "error", readErr)
				nextRead = time.Now().Add(30 * time.Second)
			}
		}
		if delivered == 0 && collected == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
	return ctx.Err()
}
