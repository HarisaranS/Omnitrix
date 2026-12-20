package windowsevent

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

const maxBatchBytes = 640 << 10

var (
	filePattern    = regexp.MustCompile(`^[0-9]{20}\.batch$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	eventIDPattern = regexp.MustCompile(`^win4625-[a-f0-9]{64}$`)
)

type checkpoint struct {
	Sequence uint64 `json:"sequence"`
	Cursor
}

type batch struct {
	Previous Cursor        `json:"previous"`
	Next     Cursor        `json:"next"`
	Records  []EventRecord `json:"records"`
}

type Spool struct {
	path, target, token, host string
	maxBatches                int
	lock                      *os.File
	ack, tail                 checkpoint
}

// Open binds a spool to its original intake URL, collector credential and host.
// A drained spool may be rebound to a rotated credential for the same host and URL.
func Open(path, target, token, host string, maxBatches int) (*Spool, error) {
	if target == "" || token == "" || !hostPattern.MatchString(host) || maxBatches < 1 || maxBatches > 4096 {
		return nil, errors.New("invalid Windows connector spool settings")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return nil, errors.New("Windows spool directory must already exist")
	}
	lock, err := collector.LockCheckpoint(filepath.Join(path, "connector"))
	if err != nil {
		return nil, fmt.Errorf("lock Windows connector spool: %w", err)
	}
	s := &Spool{path: path, target: target, token: token, host: host, maxBatches: maxBatches, lock: lock}
	if err := s.load(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) Close()          { s.lock.Close() }
func (s *Spool) Pending() uint64 { return s.tail.Sequence - s.ack.Sequence }

func validCursor(c Cursor) bool {
	return (c.Bookmark == "" && c.EventID == "") ||
		(c.Bookmark != "" && len(c.Bookmark) <= maxBookmarkBytes && eventIDPattern.MatchString(c.EventID))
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
		return errors.New("invalid Windows connector state file")
	}
	return nil
}

func (s *Spool) save(name string, value any, limit int) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > limit {
		return errors.New("Windows connector state exceeds its size limit")
	}
	tmp, err := os.CreateTemp(s.path, ".windows-pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	syncErr := tmp.Sync()
	if err := errors.Join(writeErr, syncErr, tmp.Close()); err != nil {
		return err
	}
	return publishFile(tmp.Name(), filepath.Join(s.path, name))
}

func batchName(sequence uint64) string { return fmt.Sprintf("%020d.batch", sequence) }

func (s *Spool) readBatch(sequence uint64) (batch, error) {
	var result batch
	err := readFile(filepath.Join(s.path, batchName(sequence)), maxBatchBytes, &result)
	if err != nil {
		return result, err
	}
	if !validCursor(result.Previous) || !validCursor(result.Next) || len(result.Records) == 0 ||
		len(result.Records) > BatchSize || result.Next.EventID != result.Records[len(result.Records)-1].ID {
		return result, errors.New("invalid Windows connector batch")
	}
	return result, nil
}

func (s *Spool) load() error {
	binding := sha256.Sum256([]byte(s.target + "\x00" + s.host))
	credential := sha256.Sum256([]byte(s.token))
	expected := [2]string{hex.EncodeToString(binding[:]), hex.EncodeToString(credential[:])}
	var found [2]string
	bindErr := readFile(filepath.Join(s.path, "binding.json"), 256, &found)
	if bindErr != nil && !errors.Is(bindErr, fs.ErrNotExist) {
		return bindErr
	}
	if bindErr == nil && found[0] != expected[0] {
		return errors.New("Windows spool belongs to a different host or intake URL")
	}
	ackErr := readFile(filepath.Join(s.path, "checkpoint.json"), maxBatchBytes, &s.ack)
	if ackErr != nil && !errors.Is(ackErr, fs.ErrNotExist) {
		return ackErr
	}
	if !validCursor(s.ack.Cursor) || (s.ack.Sequence == 0) != (s.ack.EventID == "") {
		return errors.New("invalid Windows event checkpoint")
	}
	s.tail = s.ack
	entries, err := os.ReadDir(s.path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".windows-pending-") && !entry.IsDir() {
			if err := os.Remove(filepath.Join(s.path, name)); err != nil {
				return err
			}
			continue
		}
		if !filePattern.MatchString(name) {
			continue
		}
		if bindErr != nil {
			return errors.New("Windows spool has buffered events without a binding")
		}
		sequence, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil {
			return err
		}
		if sequence <= s.ack.Sequence {
			if err := os.Remove(filepath.Join(s.path, name)); err != nil {
				return err
			}
			continue
		}
		if sequence != s.tail.Sequence+1 {
			return errors.New("Windows spool has a missing batch")
		}
		item, err := s.readBatch(sequence)
		if err != nil {
			return err
		}
		if item.Previous != s.tail.Cursor {
			return errors.New("Windows spool bookmarks are discontinuous")
		}
		s.tail = checkpoint{sequence, item.Next}
	}
	if bindErr != nil && s.ack.Sequence != 0 {
		return errors.New("Windows spool has a checkpoint without a binding")
	}
	if found != expected {
		if s.Pending() != 0 {
			return errors.New("drain the Windows event spool before rotating its credential")
		}
		return s.save("binding.json", expected, 256)
	}
	return nil
}

// Collect durably appends one batch before advancing the in-memory read cursor.
// The newest pending batch carries its own bookmark, so restart needs no second write.
func (s *Spool) Collect(ctx context.Context, read Reader) (int, error) {
	if s.Pending() >= uint64(s.maxBatches) {
		return 0, nil
	}
	observations, err := read(ctx, s.tail.Cursor, s.host)
	if err != nil {
		return 0, ReadError{err}
	}
	if len(observations) == 0 {
		return 0, nil
	}
	if len(observations) > BatchSize {
		return 0, errors.New("Windows reader exceeded its batch limit")
	}
	item := batch{Previous: s.tail.Cursor}
	for _, observed := range observations {
		event, err := normalizeXML(s.host, observed.XML)
		if err != nil {
			return 0, err
		}
		if observed.Bookmark == "" || event.ID == item.Previous.EventID || event.ID == item.Next.EventID {
			return 0, errors.New("invalid or repeated Windows event bookmark")
		}
		item.Next = Cursor{Bookmark: observed.Bookmark, EventID: event.ID}
		if !validCursor(item.Next) {
			return 0, errors.New("invalid or repeated Windows event bookmark")
		}
		item.Records = append(item.Records, event)
	}
	sequence := s.tail.Sequence + 1
	if err := s.save(batchName(sequence), item, maxBatchBytes); err != nil {
		return 0, fmt.Errorf("persist Windows batch: %w", err)
	}
	s.tail = checkpoint{sequence, item.Next}
	return len(item.Records), nil
}

// Forward leaves the batch intact until intake has acknowledged every record.
func (s *Spool) Forward(ctx context.Context, client *http.Client) (int, error) {
	if s.Pending() == 0 {
		return 0, nil
	}
	sequence := s.ack.Sequence + 1
	item, err := s.readBatch(sequence)
	if err != nil {
		return 0, err
	}
	err = collector.Send(ctx, client, s.target, s.token, item.Records)
	var status collector.HTTPError
	if len(item.Records) > 1 && errors.As(err, &status) && status == http.StatusTooManyRequests {
		for i := range item.Records {
			err = collector.Send(ctx, client, s.target, s.token, item.Records[i:i+1])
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
	if err := os.Remove(filepath.Join(s.path, batchName(sequence))); err != nil {
		return 0, err
	}
	s.ack = next
	return len(item.Records), nil
}

type DeliveryError struct{ Err error }

func (e DeliveryError) Error() string { return e.Err.Error() }

type ReadError struct{ Err error }

func (e ReadError) Error() string { return e.Err.Error() }
