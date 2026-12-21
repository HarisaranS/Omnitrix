package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
	"github.com/jackc/pgx/v5"
)

func (s server) downloadAuditorPackage(w http.ResponseWriter, r *http.Request, _ session) {
	signer := s.evidenceSigner
	if signer == nil || signer.trustKey == nil {
		problem(w, http.StatusServiceUnavailable, "Configure a dedicated trust bundle signing key.")
		return
	}
	var data []byte
	err := s.withActiveTrustSigner(r.Context(), func(ctx context.Context, tx pgx.Tx) error {
		now := time.Now()
		bundle, err := signer.signedEvidenceKeys(ctx, tx, now)
		if err != nil {
			return err
		}
		revocations, err := signer.signedTrustRevocations(ctx, tx, now)
		if err != nil {
			return err
		}
		data, err = evidencebundle.MakeAuditorPackage(signer.issuer, bundle, revocations)
		return err
	})
	if errors.Is(err, errInactiveTrustKey) {
		problem(w, http.StatusServiceUnavailable, "This replica has a retired trust-bundle signing key. Retry after the rollout.")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="omnitrix-auditor-package.json"`)
	w.Header().Set("X-Omnitrix-Auditor-Package-SHA256", evidencebundle.Digest(data))
	w.Header().Set("X-Omnitrix-Trust-Signing-Key-ID", signer.trustKeyID)
	_, _ = w.Write(data)
}
