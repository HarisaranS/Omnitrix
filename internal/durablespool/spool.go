package durablespool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

const (
	maxBatchBytes    = 640 << 10
	maxBookmarkBytes = 4 << 10
	BatchSize        = 8
)

type Cursor struct {
	Bookmark string `json:"bookmark"`
	EventID  string `json:"event_id"`
}

type Entry[T any] struct {
	Bookmark string
	Record   collector.Record[T]
}

type Reader[T any] func(context.Context, Cursor, string) ([]Entry[T], error)

type Config struct {
	Path, Target, Token, Host string
	Stream, IDPrefix          string
	MaxBatches                int
}

var (
	filePattern    = regexp.MustCompile(`^[0-9]{20}\.batch$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	eventIDPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type checkpoint struct {
	Sequence uint64 `json:"sequence"`
	Cursor
}

type batch[T any] struct {
	Previous Cursor                `json:"previous"`
	Next     Cursor                `json:"next"`
	Records  []collector.Record[T] `json:"records"`
}

type Spool[T any] struct {
	config    Config
	lock      *os.File
	ack, tail checkpoint
}

// Open binds a spool to its original intake URL, collector credential and host.
// A drained spool may be rebound to a rotated credential for the same host and URL.
func Open[T any](config Config) (*Spool[T], error) {
	if config.Target == "" || config.Token == "" || !hostPattern.MatchString(config.Host) ||
		config.IDPrefix == "" || config.MaxBatches < 1 || config.MaxBatches > 4096 {
		return nil, errors.New("invalid collector spool settings")
	}
	info, err := os.Stat(config.Path)
	if err != nil || !info.IsDir() {
		return nil, errors.New("collector spool directory must already exist")
	}
	lock, err := collector.LockCheckpoint(filepath.Join(config.Path, "connector"))
	if err != nil {
		return nil, fmt.Errorf("lock collector spool: %w", err)
	}
	s := &Spool[T]{config: config, lock: lock}
	if err := s.load(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool[T]) Close()          { s.lock.Close() }
func (s *Spool[T]) Pending() uint64 { return s.tail.Sequence - s.ack.Sequence }

func (s *Spool[T]) validCursor(c Cursor) bool {
	return (c.Bookmark == "" && c.EventID == "") ||
		(c.Bookmark != "" && len(c.Bookmark) <= maxBookmarkBytes && strings.HasPrefix(c.EventID, s.config.IDPrefix) && eventIDPattern.MatchString(strings.TrimPrefix(c.EventID, s.config.IDPrefix)))
}

func readFile(path string, limit int64, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit || json.Unmarshal(data, value) != nil {
		return errors.New("invalid collector state file")
	}
	return nil
}

func (s *Spool[T]) save(name string, value any, limit int) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > limit {
		return errors.New("collector state exceeds its size limit")
	}
	tmp, err := os.CreateTemp(s.config.Path, ".collector-pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	syncErr := tmp.Sync()
	if err := errors.Join(writeErr, syncErr, tmp.Close()); err != nil {
		return err
	}
	return publishFile(tmp.Name(), filepath.Join(s.config.Path, name))
}

func batchName(sequence uint64) string { return fmt.Sprintf("%020d.batch", sequence) }

func (s *Spool[T]) readBatch(sequence uint64) (batch[T], error) {
	var result batch[T]
	err := readFile(filepath.Join(s.config.Path, batchName(sequence)), maxBatchBytes, &result)
	if err != nil {
		return result, err
	}
	if !s.validCursor(result.Previous) || !s.validCursor(result.Next) || len(result.Records) == 0 ||
		len(result.Records) > BatchSize || result.Next.EventID != result.Records[len(result.Records)-1].ID {
		return result, errors.New("invalid collector batch")
	}
	return result, nil
}

func (s *Spool[T]) load() error {
	scope := s.config.Target + "\x00" + s.config.Host
	if s.config.Stream != "" {
		scope += "\x00" + s.config.Stream
	}
	binding := sha256.Sum256([]byte(scope))
	credential := sha256.Sum256([]byte(s.config.Token))
	expected := [2]string{hex.EncodeToString(binding[:]), hex.EncodeToString(credential[:])}
	var found [2]string
	bindErr := readFile(filepath.Join(s.config.Path, "binding.json"), 256, &found)
	if bindErr != nil && !errors.Is(bindErr, fs.ErrNotExist) {
		return bindErr
	}
	if bindErr == nil && found[0] != expected[0] {
		return errors.New("collector spool belongs to a different host, stream, or intake URL")
	}
	ackErr := readFile(filepath.Join(s.config.Path, "checkpoint.json"), maxBatchBytes, &s.ack)
	if ackErr != nil && !errors.Is(ackErr, fs.ErrNotExist) {
		return ackErr
	}
	if !s.validCursor(s.ack.Cursor) || (s.ack.Sequence == 0) != (s.ack.EventID == "") {
		return errors.New("invalid collector checkpoint")
	}
	s.tail = s.ack
	entries, err := os.ReadDir(s.config.Path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if (strings.HasPrefix(name, ".windows-pending-") || strings.HasPrefix(name, ".collector-pending-")) && !entry.IsDir() {
			if err := os.Remove(filepath.Join(s.config.Path, name)); err != nil {
				return err
			}
			continue
		}
		if !filePattern.MatchString(name) {
			continue
		}
		if bindErr != nil {
			return errors.New("collector spool has buffered events without a binding")
		}
		sequence, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil {
			return err
		}
		if sequence <= s.ack.Sequence {
			if err := os.Remove(filepath.Join(s.config.Path, name)); err != nil {
				return err
			}
			continue
		}
		if sequence != s.tail.Sequence+1 {
			return errors.New("collector spool has a missing batch")
		}
		item, err := s.readBatch(sequence)
		if err != nil {
			return err
		}
		if item.Previous != s.tail.Cursor {
			return errors.New("collector spool bookmarks are discontinuous")
		}
		s.tail = checkpoint{sequence, item.Next}
	}
	if bindErr != nil && s.ack.Sequence != 0 {
		return errors.New("collector spool has a checkpoint without a binding")
	}
	if found != expected {
		if s.Pending() != 0 {
			return errors.New("drain the collector spool before rotating its credential")
		}
		return s.save("binding.json", expected, 256)
	}
	return nil
}

// Collect durably appends one batch before advancing the in-memory read cursor.
// The newest pending batch carries its own bookmark, so restart needs no second write.
func (s *Spool[T]) Collect(ctx context.Context, read Reader[T]) (int, error) {
	if s.Pending() >= uint64(s.config.MaxBatches) {
		return 0, nil
	}
	observations, err := read(ctx, s.tail.Cursor, s.config.Host)
	if err != nil {
		return 0, ReadError{err}
	}
	if len(observations) == 0 {
		return 0, nil
	}
	if len(observations) > BatchSize {
		return 0, errors.New("collector reader exceeded its batch limit")
	}
	item := batch[T]{Previous: s.tail.Cursor}
	for _, observed := range observations {
		event := observed.Record
		if observed.Bookmark == "" || event.ID == item.Previous.EventID || event.ID == item.Next.EventID {
			return 0, errors.New("invalid or repeated collector bookmark")
		}
		item.Next = Cursor{Bookmark: observed.Bookmark, EventID: event.ID}
		if !s.validCursor(item.Next) {
			return 0, errors.New("invalid or repeated collector bookmark")
		}
		item.Records = append(item.Records, event)
	}
	sequence := s.tail.Sequence + 1
	if err := s.save(batchName(sequence), item, maxBatchBytes); err != nil {
		return 0, fmt.Errorf("persist collector batch: %w", err)
	}
	s.tail = checkpoint{sequence, item.Next}
	return len(item.Records), nil
}

// Forward leaves the batch intact until intake has acknowledged every record.
func (s *Spool[T]) Forward(ctx context.Context, client *http.Client) (int, error) {
	if s.Pending() == 0 {
		return 0, nil
	}
	sequence := s.ack.Sequence + 1
	item, err := s.readBatch(sequence)
	if err != nil {
		return 0, err
	}
	err = collector.Send(ctx, client, s.config.Target, s.config.Token, item.Records)
	var status collector.HTTPError
	if len(item.Records) > 1 && errors.As(err, &status) && status == http.StatusTooManyRequests {
		for i := range item.Records {
			err = collector.Send(ctx, client, s.config.Target, s.config.Token, item.Records[i:i+1])
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		return 0, DeliveryError{err}
	}
	next := checkpoint{sequence, item.Next}
	if err := s.save("checkpoint.json", next, maxBatchBytes); err != nil {
		return 0, err
	}
	if err := os.Remove(filepath.Join(s.config.Path, batchName(sequence))); err != nil {
		return 0, err
	}
	s.ack = next
	return len(item.Records), nil
}

type DeliveryError struct{ Err error }

func (e DeliveryError) Error() string { return e.Err.Error() }

type ReadError struct{ Err error }

func (e ReadError) Error() string { return e.Err.Error() }
