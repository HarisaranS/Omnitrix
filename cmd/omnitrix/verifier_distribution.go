package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
	"github.com/jackc/pgx/v5"
)

const verifierFilename = "omnitrix-offline-verifier.html"

type verifierDistribution struct {
	page        []byte
	checksum    []byte
	signature   []byte
	fingerprint string
}

// Keep the artifact and its detached signature tied to the same immutable
// bytes, including when deployment files change during a rollout.
func loadVerifierDistribution(web string, signer *evidenceSigner) (*verifierDistribution, error) {
	if signer == nil || signer.trustKey == nil {
		return nil, nil
	}
	file, err := os.Open(filepath.Join(web, "offline-verifier", verifierFilename))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 16 << 20
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return nil, errors.New("standalone verifier must be a regular HTML file of at most 16 MiB")
	}
	page, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(page) == 0 || len(page) > limit {
		return nil, errors.New("standalone verifier HTML is empty or exceeds its size limit")
	}
	fingerprint := evidencebundle.Digest(page)
	checksum := fmt.Appendf(nil, "%s  %s\n", fingerprint, verifierFilename)
	return &verifierDistribution{
		page: page, checksum: checksum, signature: ed25519.Sign(signer.trustKey, checksum), fingerprint: fingerprint,
	}, nil
}

func (s server) verifierDownload(name, mediaType string, selectBytes func(*verifierDistribution) []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.verifier == nil {
			problem(w, http.StatusServiceUnavailable, "A signed verifier download is unavailable on this replica.")
			return
		}
		if err := s.withActiveTrustSigner(r.Context(), func(context.Context, pgx.Tx) error { return nil }); err != nil {
			if errors.Is(err, errInactiveTrustKey) {
				problem(w, http.StatusServiceUnavailable, "This replica has a retired trust-bundle signing key. Retry after the rollout.")
			} else {
				dbError(w, err)
			}
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		w.Header().Set("X-Omnitrix-Trust-Signing-Key-ID", s.evidenceSigner.trustKeyID)
		w.Header().Set("X-Omnitrix-Verifier-SHA256", s.verifier.fingerprint)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(selectBytes(s.verifier)))
	}
}
