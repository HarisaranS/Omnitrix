package main

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"

	"github.com/jackc/pgx/v5"
)

const exportCustodyLimit = 10000

var (
	caseExportSlots          = make(chan struct{}, 2)
	errExportClosureRequired = errors.New("closure report required for evidence export")
	errExportCustodyLimit    = errors.New("case export custody limit exceeded")
)

type exportArtifact struct {
	caseArtifact
	Path string `json:"path"`
}

type exportCustodyEntry struct {
	artifactCustodyEntry
	ArtifactID string `json:"artifact_id"`
}

type evidenceSigner struct {
	issuer     string
	keyID      string
	key        ed25519.PrivateKey
	trustKey   ed25519.PrivateKey
	trustKeyID string
}

func loadEvidenceSigner() (*evidenceSigner, error) {
	issuer := os.Getenv("OMNITRIX_EVIDENCE_ISSUER")
	path := os.Getenv("OMNITRIX_EVIDENCE_SIGNING_KEY_FILE")
	trustPath := os.Getenv("OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE")
	if issuer == "" && path == "" && trustPath == "" {
		return nil, nil
	}
	if !identifier.MatchString(issuer) || path == "" {
		return nil, errors.New("configure a valid OMNITRIX_EVIDENCE_ISSUER and OMNITRIX_EVIDENCE_SIGNING_KEY_FILE")
	}
	key, err := evidencebundle.ReadPrivateKey(path)
	if err != nil {
		return nil, errors.New("cannot load the Ed25519 evidence signing key from OMNITRIX_EVIDENCE_SIGNING_KEY_FILE")
	}
	keyID, err := evidencebundle.KeyID(key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	signer := &evidenceSigner{issuer: issuer, keyID: keyID, key: key}
	if trustPath != "" {
		signer.trustKey, err = evidencebundle.ReadPrivateKey(trustPath)
		if err != nil {
			return nil, errors.New("cannot load the Ed25519 trust signing key from OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE")
		}
		signer.trustKeyID, err = evidencebundle.KeyID(signer.trustKey.Public().(ed25519.PublicKey))
		if err != nil || signer.trustKeyID == keyID {
			return nil, errors.New("the trust signing key must be distinct from the evidence signing key")
		}
	}
	return signer, nil
}

type evidenceExportManifest struct {
	evidencebundle.Manifest
	Artifacts []exportArtifact `json:"artifacts"`
}

func artifactExportPath(id string) string {
	return "artifacts/" + id + ".bin"
}

func writeEvidenceEntry(zipFile *zip.Writer, name string, data []byte) error {
	entry, err := zipFile.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		return err
	}
	_, err = entry.Write(data)
	return err
}

func (s server) exportCaseEvidence(w http.ResponseWriter, r *http.Request, p session) {
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		problem(w, http.StatusForbidden, "Open the evidence export from the workspace.")
		return
	}
	if s.evidenceSigner == nil {
		problem(w, http.StatusServiceUnavailable, "Signed evidence exports require a configured deployment signing key.")
		return
	}
	select {
	case caseExportSlots <- struct{}{}:
		defer func() { <-caseExportSlots }()
	default:
		problem(w, http.StatusServiceUnavailable, "Evidence exports are busy. Retry shortly.")
		return
	}
	file, err := os.CreateTemp("", "omnitrix-evidence-*.zip")
	if err != nil {
		dbError(w, err)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()

	ctx := r.Context()
	manifest := evidenceExportManifest{
		Manifest: evidencebundle.Manifest{
			Version: evidencebundle.Version, Tenant: p.Tenant, CaseID: r.PathValue("id"), Actor: p.actor(),
			Issuer: s.evidenceSigner.issuer, KeyID: s.evidenceSigner.keyID,
			ClosurePath: evidencebundle.ClosurePath, CustodyPath: evidencebundle.CustodyPath, ChecksumsPath: evidencebundle.ChecksumsPath,
		},
		Artifacts: []exportArtifact{},
	}
	var integrityFailed bool
	err = s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := s.evidenceSigner.lockActive(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT status,gen_random_uuid()::text,transaction_timestamp()
			FROM omnitrix.cases WHERE tenant=$1 AND id=$2`, p.Tenant, manifest.CaseID).
			Scan(&manifest.CaseStatus, &manifest.ID, &manifest.SnapshotAt); err != nil {
			return err
		}
		closure, err := readExportClosure(ctx, tx, p.Tenant, manifest.CaseID)
		if err != nil {
			return err
		}
		manifest.ClosureRevision = closure.Revision
		artifacts, err := readExportArtifacts(ctx, tx, p.Tenant, manifest.CaseID)
		if err != nil {
			return err
		}
		custody, err := readExportCustody(ctx, tx, p.Tenant, manifest.CaseID)
		if err != nil {
			return err
		}

		zipFile := zip.NewWriter(file)
		for _, item := range artifacts {
			var payload []byte
			if err := tx.QueryRow(ctx, `SELECT payload FROM omnitrix.case_artifacts
				WHERE tenant=$1 AND case_id=$2 AND id=$3`, p.Tenant, manifest.CaseID, item.ID).Scan(&payload); err != nil {
				return err
			}
			actual := artifactDigest(payload)
			if len(payload) != item.Bytes || actual != item.SHA256 {
				integrityFailed = true
				return auditRead(ctx, tx, p, "evidence.artifact_integrity_failed", item.ID, map[string]any{
					"case_id": manifest.CaseID, "export_id": manifest.ID,
					"expected_sha256": item.SHA256, "actual_sha256": actual, "bytes": len(payload),
				})
			}
			entryPath := artifactExportPath(item.ID)
			if err := writeEvidenceEntry(zipFile, entryPath, payload); err != nil {
				return err
			}
			manifest.Members = append(manifest.Members, evidencebundle.Member{Path: entryPath, SHA256: actual, Bytes: int64(len(payload))})
			manifest.Artifacts = append(manifest.Artifacts, exportArtifact{caseArtifact: item, Path: entryPath})
		}

		for _, entry := range []struct {
			name string
			data any
		}{
			{manifest.ClosurePath, closure},
			{manifest.CustodyPath, custody},
		} {
			data, err := json.MarshalIndent(entry.data, "", "  ")
			if err != nil {
				return err
			}
			data = append(data, '\n')
			if err := writeEvidenceEntry(zipFile, entry.name, data); err != nil {
				return err
			}
			manifest.Members = append(manifest.Members, evidencebundle.Member{
				Path: entry.name, SHA256: evidencebundle.Digest(data), Bytes: int64(len(data)),
			})
		}
		signed, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		signed = append(signed, '\n')
		if err := writeEvidenceEntry(zipFile, evidencebundle.ManifestPath, signed); err != nil {
			return err
		}
		if err := writeEvidenceEntry(zipFile, evidencebundle.SignaturePath, ed25519.Sign(s.evidenceSigner.key, signed)); err != nil {
			return err
		}
		if err := writeEvidenceEntry(zipFile, evidencebundle.ChecksumsPath, []byte(evidencebundle.Checksums(signed, manifest.Members))); err != nil {
			return err
		}
		if err := zipFile.Close(); err != nil {
			return err
		}
		for _, artifact := range manifest.Artifacts {
			if err := auditRead(ctx, tx, p, "evidence.artifact_exported", artifact.ID, map[string]any{
				"case_id": manifest.CaseID, "export_id": manifest.ID, "sha256": artifact.SHA256, "bytes": artifact.Bytes,
			}); err != nil {
				return err
			}
		}
		return auditRead(ctx, tx, p, "case.evidence_export_released", manifest.CaseID, map[string]any{
			"export_id": manifest.ID, "closure_revision": closure.Revision, "artifact_count": len(manifest.Artifacts),
			"issuer": manifest.Issuer, "signing_key_id": manifest.KeyID, "manifest_sha256": evidencebundle.Digest(signed),
		})
	})
	switch {
	case errors.Is(err, errInactiveEvidenceKey):
		problem(w, http.StatusServiceUnavailable, "This replica has a retired evidence signing key. Retry after the rollout.")
		return
	case errors.Is(err, errExportClosureRequired):
		problem(w, http.StatusConflict, "File a closure report before exporting case evidence.")
		return
	case errors.Is(err, errExportCustodyLimit):
		problem(w, http.StatusConflict, "Custody history exceeds the case evidence export limit.")
		return
	case err != nil:
		dbError(w, err)
		return
	case integrityFailed:
		problem(w, http.StatusConflict, "Evidence failed integrity verification. The export was withheld.")
		return
	}
	size, err := file.Seek(0, io.SeekEnd)
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "omnitrix-case-" + manifest.CaseID + ".zip"}))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	_, _ = io.Copy(w, file)
}

func readExportClosure(ctx context.Context, tx pgx.Tx, tenant, caseID string) (closureReport, error) {
	var item closureReport
	err := tx.QueryRow(ctx, `SELECT `+closureReportFields+` FROM omnitrix.case_closure_reports
		WHERE tenant=$1 AND case_id=$2 ORDER BY case_revision DESC LIMIT 1`, tenant, caseID).
		Scan(&item.ID, &item.Revision, &item.CreatedAt, &item.Author, &item.Disposition, &item.Report, &item.Evidence, &item.Limited)
	if errors.Is(err, pgx.ErrNoRows) {
		return item, errExportClosureRequired
	}
	if err != nil {
		return item, err
	}
	for i := range item.Evidence {
		link := &item.Evidence[i]
		if link.Kind == "artifact" {
			link.Href = artifactExportPath(link.ID)
		} else {
			link.Href = evidenceHref(tenant, link.Kind, link.ID)
		}
	}
	return item, nil
}

func readExportArtifacts(ctx context.Context, tx pgx.Tx, tenant, caseID string) ([]caseArtifact, error) {
	rows, err := tx.Query(ctx, `SELECT `+artifactFields+` FROM omnitrix.case_artifacts
		WHERE tenant=$1 AND case_id=$2 ORDER BY id`, tenant, caseID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[caseArtifact])
}

func readExportCustody(ctx context.Context, tx pgx.Tx, tenant, caseID string) ([]exportCustodyEntry, error) {
	rows, err := tx.Query(ctx, `SELECT log.evidence_id::text,log.action,log.actor,log.created_at,f.id::text
		FROM omnitrix.case_artifacts f JOIN omnitrix.audit log ON log.tenant=f.tenant AND log.resource=f.id::text
		WHERE f.tenant=$1 AND f.case_id=$2 AND log.action IN (`+artifactCustodyActions+`)
		ORDER BY log.created_at,log.evidence_id LIMIT $3`, tenant, caseID, exportCustodyLimit+1)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (exportCustodyEntry, error) {
		var item exportCustodyEntry
		err := row.Scan(&item.ID, &item.Action, &item.Actor, &item.At, &item.ArtifactID)
		return item, err
	})
	if err == nil && len(items) > exportCustodyLimit {
		return nil, errExportCustodyLimit
	}
	return items, err
}
