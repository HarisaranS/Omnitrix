package sysloggateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/collector"
)

const maxRecord = 128 << 10
const batchSize = 6

var pendingFile = regexp.MustCompile(`^\.pending-[0-9]+$`)
var recordFile = regexp.MustCompile(`^[0-9]{19}-[a-f0-9]{32}\.json$`)

type queuedFile struct {
	name string
	size int64
}

type Spool struct {
	target, token   string
	dir             *os.File
	lock            *os.File
	mu              sync.Mutex
	changed         chan struct{}
	files           []queuedFile
	bytes, maxBytes int64
	maxFiles        int
}

func OpenSpool(path, target, token string, maxBytes int64, maxFiles int) (*Spool, error) {
	if target == "" || token == "" || maxBytes < maxRecord || maxFiles < 1 {
		return nil, errors.New("invalid syslog spool configuration")
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		dir.Close()
		return nil, errors.New("syslog spool must be a private directory")
	}
	lock, err := collector.LockCheckpoint(filepath.Join(path, "gateway"))
	if err != nil {
		dir.Close()
		return nil, err
	}
	s := &Spool{target: target, token: token, dir: dir, lock: lock, changed: make(chan struct{}), maxBytes: maxBytes, maxFiles: maxFiles}
	if err := s.load(target, token); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) Close() {
	s.lock.Close()
	s.dir.Close()
}

func (s *Spool) load(target, token string) error {
	entries, err := os.ReadDir(s.dir.Name())
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if pendingFile.MatchString(entry.Name()) {
			if err := os.Remove(filepath.Join(s.dir.Name(), entry.Name())); err != nil {
				return err
			}
			continue
		}
		if !recordFile.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > maxRecord {
			return errors.New("invalid syslog spool record")
		}
		s.files = append(s.files, queuedFile{entry.Name(), info.Size()})
		s.bytes += info.Size()
	}
	binding := filepath.Join(s.dir.Name(), "binding")
	expected := sha256.Sum256([]byte(target + "\x00" + token))
	existing, err := os.ReadFile(binding)
	if err == nil && string(existing) == hex.EncodeToString(expected[:]) {
		// Also make recovered directory entries durable before forwarding.
		return s.dir.Sync()
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(s.files) != 0 {
		return errors.New("syslog spool contains records for a different destination or credential")
	}
	return s.publish("binding", []byte(hex.EncodeToString(expected[:])))
}

func (s *Spool) publish(name string, data []byte) error {
	tmp, err := os.CreateTemp(s.dir.Name(), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	syncErr := tmp.Sync()
	if err := errors.Join(writeErr, syncErr, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.dir.Name(), name)); err != nil {
		return err
	}
	return s.dir.Sync()
}

func (s *Spool) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Spool) enqueue(ctx context.Context, event record) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	event.ID = "syslog-" + hex.EncodeToString(nonce[:])
	data, err := json.Marshal(event)
	if err != nil || len(data) > maxRecord {
		return errors.New("cannot encode syslog record")
	}
	size := int64(len(data))
	for {
		s.mu.Lock()
		if s.bytes+size <= s.maxBytes && len(s.files) < s.maxFiles {
			name := fmt.Sprintf("%019d-%s.json", time.Now().UnixNano(), event.ID[7:])
			err := s.publish(name, data)
			if err == nil {
				s.files = append(s.files, queuedFile{name, size})
				s.bytes += size
				s.signal()
			}
			s.mu.Unlock()
			return err
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (s *Spool) next(ctx context.Context) ([]queuedFile, error) {
	for {
		s.mu.Lock()
		if len(s.files) > 0 {
			items := slices.Clone(s.files[:min(batchSize, len(s.files))])
			s.mu.Unlock()
			return items, nil
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (s *Spool) acknowledge(items []queuedFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		err := os.Remove(filepath.Join(s.dir.Name(), item.name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := s.dir.Sync(); err != nil {
		return err
	}
	for _, item := range items {
		s.bytes -= item.size
	}
	clear(s.files[:len(items)])
	s.files = s.files[len(items):]
	s.signal()
	return nil
}
