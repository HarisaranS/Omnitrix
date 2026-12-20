package windowsevent

import (
	"context"
	"net/http"

	"github.com/HarisaranS/Omnitrix/internal/durablespool"
)

type DeliveryError = durablespool.DeliveryError
type ReadError = durablespool.ReadError

type Spool struct {
	*durablespool.Spool[Evidence]
}

func Open(path, target, token, host string, maxBatches int) (*Spool, error) {
	spool, err := durablespool.Open[Evidence](durablespool.Config{
		Path: path, Target: target, Token: token, Host: host, IDPrefix: "win4625-", MaxBatches: maxBatches,
	})
	if err != nil {
		return nil, err
	}
	return &Spool{spool}, nil
}

func (s *Spool) Collect(ctx context.Context, read Reader) (int, error) {
	return s.Spool.Collect(ctx, adapt(read))
}

func (s *Spool) Run(ctx context.Context, client *http.Client, read Reader) error {
	return s.Spool.Run(ctx, client, adapt(read), "windows-event")
}

func adapt(read Reader) durablespool.Reader[Evidence] {
	return func(ctx context.Context, cursor Cursor, host string) ([]durablespool.Entry[Evidence], error) {
		observations, err := read(ctx, cursor, host)
		if err != nil {
			return nil, err
		}
		entries := make([]durablespool.Entry[Evidence], 0, len(observations))
		for _, observation := range observations {
			event, err := normalizeXML(host, observation.XML)
			if err != nil {
				return nil, err
			}
			entries = append(entries, durablespool.Entry[Evidence]{Bookmark: observation.Bookmark, Record: event})
		}
		return entries, nil
	}
}
