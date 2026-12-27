package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
)

const archiveMaxBytes = 4 << 20
const archiveBatch = 32

type eventArchive struct {
	root *os.Root
}

type archiveEntry struct {
	ID         string    `json:"id"`
	Source     string    `json:"source"`
	SourceID   string    `json:"source_event_id"`
	ReceivedAt time.Time `json:"received_at"`
	ArchivedAt time.Time `json:"archived_at,omitempty"`
}

type archivePayload struct {
	Version int             `json:"version"`
	Tenant  string          `json:"tenant"`
	Entry   archiveEntry    `json:"entry"`
	Event   json.RawMessage `json:"event"`
	Raw     []byte          `json:"raw,omitempty"`
}

func archivePath(tenant, id string, digest [sha256.Size]byte) string {
	return filepath.Join(tenant, id+"-"+hex.EncodeToString(digest[:])+".json")
}

func syncArchiveDirectory(root *os.Root, dir string) error {
	f, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (a *eventArchive) get(tenant, id string, digest [sha256.Size]byte, size int) ([]byte, error) {
	if size < 1 || size > archiveMaxBytes {
		return nil, errors.New("invalid archive size")
	}
	f, err := a.root.Open(archivePath(tenant, id, digest))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil {
		return nil, err
	}
	if len(data) != size || sha256.Sum256(data) != digest {
		return nil, errors.New("archived event failed integrity verification")
	}
	return data, nil
}

func (a *eventArchive) put(tenant, id string, data []byte) ([sha256.Size]byte, error) {
	digest := sha256.Sum256(data)
	if len(data) < 1 || len(data) > archiveMaxBytes {
		return digest, errors.New("event exceeds archive size limit")
	}
	if _, err := a.get(tenant, id, digest, len(data)); err == nil {
		if err := syncArchiveDirectory(a.root, tenant); err != nil {
			return digest, err
		}
		return digest, syncArchiveDirectory(a.root, ".")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return digest, err
	}
	if err := a.root.MkdirAll(tenant, 0700); err != nil {
		return digest, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return digest, err
	}
	name := filepath.Join(tenant, ".archive-"+hex.EncodeToString(nonce[:]))
	f, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return digest, err
	}
	defer a.root.Remove(name)
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	if err := errors.Join(writeErr, syncErr, f.Close()); err != nil {
		return digest, err
	}
	if err := a.root.Link(name, archivePath(tenant, id, digest)); err != nil && !errors.Is(err, fs.ErrExist) {
		return digest, err
	}
	if _, err := a.get(tenant, id, digest, len(data)); err != nil {
		return digest, err
	}
	if err := syncArchiveDirectory(a.root, tenant); err != nil {
		return digest, err
	}
	return digest, syncArchiveDirectory(a.root, ".")
}

func (s server) listEventArchive(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	limit, ok := requestPageSize(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	result := page[archiveEntry]{Items: []archiveEntry{}}
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text,source,source_event_id,received_at,archived_at
			FROM omnitrix.event_archive WHERE tenant=$1 AND ($2='' OR (received_at,id) <
				(SELECT received_at,id FROM omnitrix.event_archive WHERE tenant=$1 AND id=nullif($2,'')::uuid))
			ORDER BY received_at DESC,id DESC LIMIT $3`, p.Tenant, after, limit+1)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[archiveEntry])
		if err != nil {
			return err
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			result.Next = result.Items[limit-1].ID
		}
		return auditRead(ctx, tx, p, "archive.list", "", map[string]int{"results": len(result.Items)})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, result)
}

func (s server) archivedEvent(w http.ResponseWriter, r *http.Request, p session, id string) {
	ctx := r.Context()
	var digest [sha256.Size]byte
	var size int
	var archivedAt time.Time
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var hash []byte
		if err := tx.QueryRow(ctx, `SELECT digest,storage_bytes,archived_at FROM omnitrix.event_archive
			WHERE tenant=$1 AND id=$2`, p.Tenant, id).Scan(&hash, &size, &archivedAt); err != nil {
			return err
		}
		copy(digest[:], hash)
		return nil
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if s.archive == nil {
		problem(w, http.StatusServiceUnavailable, "Event archive is unavailable.")
		return
	}
	payload, err := s.archive.get(p.Tenant, id, digest, size)
	var record archivePayload
	if err != nil || json.Unmarshal(payload, &record) != nil || record.Version != 1 || record.Tenant != p.Tenant || record.Entry.ID != id {
		problem(w, http.StatusServiceUnavailable, "Event archive is unavailable or failed verification.")
		return
	}
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		return auditRead(ctx, tx, p, "archive.event_retrieved", id, map[string]int{"archive_bytes": size})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("view") == "raw" {
		reply(w, http.StatusOK, map[string]string{"raw": string(record.Raw)})
		return
	}
	if r.URL.Query().Get("view") == "summary" {
		record.Raw = nil
	}
	reply(w, http.StatusOK, struct {
		archiveEntry
		Event json.RawMessage `json:"event"`
		Raw   string          `json:"raw,omitempty"`
	}{archiveEntry{ID: id, Source: record.Entry.Source, SourceID: record.Entry.SourceID,
		ReceivedAt: record.Entry.ReceivedAt, ArchivedAt: archivedAt}, record.Event, string(record.Raw)})
}

func archiveExpired(ctx context.Context, tx pgx.Tx, storage *eventArchive, tenant string, days int) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT candidate.id::text,candidate.source,candidate.source_event_id,
		candidate.received_at,candidate.normalized,candidate.raw
		FROM omnitrix.events candidate
		WHERE candidate.tenant=$1 AND candidate.processed_at IS NOT NULL
		AND candidate.received_at < statement_timestamp() - $2::integer * interval '24 hours'
		AND NOT EXISTS (SELECT FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=candidate.id)
		AND NOT EXISTS (SELECT FROM omnitrix.case_activity c WHERE c.tenant=$1 AND c.event_id=candidate.id)
		AND NOT EXISTS (SELECT FROM omnitrix.alert_sequence_events m WHERE m.tenant=$1 AND m.event_id=candidate.id)
		ORDER BY candidate.received_at,candidate.id LIMIT $3 FOR UPDATE OF candidate SKIP LOCKED`, tenant, days, archiveBatch)
	if err != nil {
		return 0, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (archivePayload, error) {
		item := archivePayload{Version: 1, Tenant: tenant}
		e := &item.Entry
		err := row.Scan(&e.ID, &e.Source, &e.SourceID, &e.ReceivedAt, &item.Event, &item.Raw)
		e.ReceivedAt = e.ReceivedAt.UTC()
		return item, err
	})
	if err != nil || len(items) == 0 {
		return 0, err
	}
	batch := &pgx.Batch{}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		data, err := json.Marshal(item)
		if err != nil {
			return 0, err
		}
		e := item.Entry
		digest, err := storage.put(tenant, e.ID, data)
		if err != nil {
			return 0, err
		}
		batch.Queue(`INSERT INTO omnitrix.event_archive (tenant,id,source,source_event_id,received_at,digest,storage_bytes)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, tenant, e.ID, e.Source, e.SourceID, e.ReceivedAt, digest[:], len(data))
		ids = append(ids, e.ID)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return 0, err
	}
	deleted, err := tx.Exec(ctx, `DELETE FROM omnitrix.events WHERE tenant=$1 AND id=ANY($2::uuid[])`, tenant, ids)
	if err != nil {
		return 0, err
	}
	count := deleted.RowsAffected()
	if count != int64(len(items)) {
		return 0, errors.New("archive manifest and expiry counts differ")
	}
	return count, audit(ctx, tx, tenant, "system:retention", "events.archived", "",
		map[string]any{"event_ids": ids, "retention_days": days})
}
