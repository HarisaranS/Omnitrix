package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const (
	artifactSizeLimit      = 4 << 20
	artifactCaseLimit      = 32
	artifactWorkspaceLimit = 64 << 20
)

type caseArtifact struct {
	ID        string    `json:"id"`
	Filename  string    `json:"filename"`
	Note      string    `json:"acquisition_note"`
	SHA256    string    `json:"sha256"`
	Bytes     int       `json:"bytes"`
	Uploader  string    `json:"uploaded_by"`
	CreatedAt time.Time `json:"created_at"`
}

const artifactFields = "id::text,filename,acquisition_note,sha256,byte_count,uploaded_by,created_at"

var (
	errArtifactConflict = errors.New("evidence upload ID already used")
	errArtifactLimit    = errors.New("forensic evidence quota reached")
)

func scanArtifact(row pgx.Row) (caseArtifact, error) {
	var item caseArtifact
	err := row.Scan(&item.ID, &item.Filename, &item.Note, &item.SHA256, &item.Bytes, &item.Uploader, &item.CreatedAt)
	return item, err
}

func artifactDigest(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

func caseExists(ctx context.Context, tx pgx.Tx, tenant, caseID string) error {
	var present bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM omnitrix.cases WHERE tenant=$1 AND id=$2)", tenant, caseID).Scan(&present); err != nil {
		return err
	}
	if !present {
		return pgx.ErrNoRows
	}
	return nil
}

func (s server) listCaseArtifacts(w http.ResponseWriter, r *http.Request, p session) {
	ctx, caseID := r.Context(), r.PathValue("id")
	var items []caseArtifact
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := caseExists(ctx, tx, p.Tenant, caseID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+artifactFields+` FROM omnitrix.case_artifacts
			WHERE tenant=$1 AND case_id=$2 ORDER BY created_at DESC,id LIMIT $3`, p.Tenant, caseID, artifactCaseLimit)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[caseArtifact])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"items": items})
}

func (s server) uploadCaseArtifact(w http.ResponseWriter, r *http.Request, p session) {
	id, caseID := r.PathValue("artifact"), r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "Evidence record not found.")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || r.Header.Get("Content-Encoding") != "" {
		problem(w, http.StatusUnsupportedMediaType, "Send the evidence as application/octet-stream without content encoding.")
		return
	}
	filename, nameErr := url.PathUnescape(r.Header.Get("X-Omnitrix-Evidence-Name"))
	note, noteErr := url.PathUnescape(r.Header.Get("X-Omnitrix-Evidence-Note"))
	note = strings.TrimSpace(note)
	expected := strings.ToLower(r.Header.Get("X-Omnitrix-Evidence-SHA256"))
	decoded, digestErr := hex.DecodeString(expected)
	if nameErr != nil || noteErr != nil || !utf8.ValidString(filename) || !utf8.ValidString(note) ||
		filename == "" || strings.TrimSpace(filename) != filename || filename == "." || filename == ".." ||
		utf8.RuneCountInString(filename) > 180 || strings.ContainsAny(filename, "/\\") || strings.ContainsFunc(filename, unicode.IsControl) ||
		utf8.RuneCountInString(note) > 1000 ||
		strings.ContainsFunc(note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) ||
		digestErr != nil || len(decoded) != sha256.Size {
		problem(w, http.StatusBadRequest, "Provide a valid filename, acquisition note up to 1,000 characters, and SHA-256 checksum.")
		return
	}
	if r.ContentLength > artifactSizeLimit {
		problem(w, http.StatusRequestEntityTooLarge, "Evidence must be at most 4 MiB.")
		return
	}
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, artifactSizeLimit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		problem(w, http.StatusRequestEntityTooLarge, "Evidence must be at most 4 MiB.")
		return
	}
	if err != nil || len(content) == 0 || artifactDigest(content) != expected {
		problem(w, http.StatusBadRequest, "The upload was incomplete, empty, or did not match its SHA-256 checksum.")
		return
	}
	ctx := r.Context()
	var result caseArtifact
	status := http.StatusCreated
	err = s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// Serialize quota accounting and retries within this workspace.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,36))", p.Tenant); err != nil {
			return err
		}
		if err := caseExists(ctx, tx, p.Tenant, caseID); err != nil {
			return err
		}
		var priorCase string
		err := tx.QueryRow(ctx, `SELECT case_id::text FROM omnitrix.case_artifacts WHERE tenant=$1 AND id=$2`,
			p.Tenant, id).Scan(&priorCase)
		if err == nil {
			if priorCase != caseID {
				return errArtifactConflict
			}
			result, err = scanArtifact(tx.QueryRow(ctx, `SELECT `+artifactFields+` FROM omnitrix.case_artifacts
				WHERE tenant=$1 AND id=$2`, p.Tenant, id))
			if err != nil {
				return err
			}
			if result.SHA256 != expected || result.Bytes != len(content) || result.Filename != filename ||
				result.Note != note || result.Uploader != p.actor() {
				return errArtifactConflict
			}
			status = http.StatusOK
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var count, bytes int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE case_id=$2),coalesce(sum(byte_count),0)
			FROM omnitrix.case_artifacts WHERE tenant=$1`, p.Tenant, caseID).Scan(&count, &bytes); err != nil {
			return err
		}
		if count >= artifactCaseLimit || bytes+int64(len(content)) > artifactWorkspaceLimit {
			return errArtifactLimit
		}
		result, err = scanArtifact(tx.QueryRow(ctx, `INSERT INTO omnitrix.case_artifacts
			(tenant,case_id,id,filename,acquisition_note,sha256,byte_count,payload,uploaded_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+artifactFields,
			p.Tenant, caseID, id, filename, note, expected, len(content), content, p.actor()))
		if err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "evidence.artifact_uploaded", id, map[string]any{
			"case_id": caseID, "sha256": expected, "bytes": len(content), "filename": filename, "acquisition_note": note,
		})
	})
	switch {
	case errors.Is(err, errArtifactConflict):
		problem(w, http.StatusConflict, "This evidence upload ID is already in use.")
	case errors.Is(err, errArtifactLimit):
		problem(w, http.StatusConflict, "The case or workspace has reached its forensic evidence limit.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, status, result)
	}
}

func (s server) downloadCaseArtifact(w http.ResponseWriter, r *http.Request, p session) {
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		problem(w, http.StatusForbidden, "Open evidence from the workspace.")
		return
	}
	id, caseID := r.PathValue("artifact"), r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		problem(w, http.StatusNotFound, "Evidence record not found.")
		return
	}
	ctx := r.Context()
	var filename, expected string
	var size int
	var content []byte
	var valid bool
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT filename,sha256,byte_count,payload FROM omnitrix.case_artifacts
			WHERE tenant=$1 AND case_id=$2 AND id=$3`, p.Tenant, caseID, id).Scan(&filename, &expected, &size, &content)
		if err != nil {
			return err
		}
		actual := artifactDigest(content)
		valid = actual == expected && len(content) == size
		action := "evidence.artifact_released"
		if !valid {
			action = "evidence.artifact_integrity_failed"
		}
		return auditRead(ctx, tx, p, action, id, map[string]any{
			"case_id": caseID, "expected_sha256": expected, "actual_sha256": actual, "bytes": len(content),
		})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if !valid {
		problem(w, http.StatusConflict, "Evidence failed integrity verification. No file was released.")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("X-Omnitrix-Evidence-SHA256", expected)
	_, _ = w.Write(content)
}

const artifactCustodyActions = `'evidence.artifact_uploaded','evidence.artifact_released','evidence.artifact_integrity_failed','evidence.artifact_exported'`

type artifactCustodyEntry struct {
	ID     string    `json:"id"`
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	At     time.Time `json:"created_at"`
}

func (s server) listArtifactCustody(w http.ResponseWriter, r *http.Request, p session) {
	const limit = 30
	id, caseID, before := r.PathValue("artifact"), r.PathValue("id"), r.URL.Query().Get("before")
	if !uuidPattern.MatchString(id) || (before != "" && !uuidPattern.MatchString(before)) {
		problem(w, http.StatusBadRequest, "Use a valid evidence ID and custody cursor.")
		return
	}
	ctx := r.Context()
	var items []artifactCustodyEntry
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.case_artifacts
			WHERE tenant=$1 AND case_id=$2 AND id=$3)`, p.Tenant, caseID, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return pgx.ErrNoRows
		}
		rows, err := tx.Query(ctx, `SELECT evidence_id::text,action,actor,created_at FROM omnitrix.audit
			WHERE tenant=$1 AND resource=$2 AND action IN (`+artifactCustodyActions+`)
			AND ($3='' OR (created_at,evidence_id)<(
				SELECT created_at,evidence_id FROM omnitrix.audit
				WHERE tenant=$1 AND resource=$2 AND evidence_id=nullif($3,'')::uuid))
			ORDER BY created_at DESC,evidence_id DESC LIMIT $4`, p.Tenant, id, before, limit+1)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[artifactCustodyEntry])
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	result := map[string]any{"items": items}
	if len(items) > limit {
		result["next"] = items[limit-1].ID
		result["items"] = items[:limit]
	}
	reply(w, http.StatusOK, result)
}
