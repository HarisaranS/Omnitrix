package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
	"github.com/jackc/pgx/v5"
)

func (s server) revokeTrustSigner(ctx context.Context, keyID, reason string) error {
	reason = strings.TrimSpace(reason)
	if keyID == "" && reason == "" {
		return nil
	}
	signer := s.evidenceSigner
	digest, err := hex.DecodeString(keyID)
	if signer == nil || signer.trustKey == nil || err != nil || len(digest) != 32 ||
		keyID != strings.ToLower(keyID) || reason == "" || utf8.RuneCountInString(reason) > 500 {
		return errors.New("trust key revocation requires a configured trust signer, a fingerprint, and a reason of at most 500 characters")
	}
	return pgx.BeginFunc(ctx, s.db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('omnitrix.evidence:' || $1, 0))", signer.issuer); err != nil {
			return err
		}
		var active string
		if err := tx.QueryRow(ctx, activeTrustKeyQuery, signer.issuer).Scan(&active); err != nil {
			return err
		}
		if active != signer.trustKeyID {
			return errInactiveTrustKey
		}
		if keyID == active {
			return errors.New("rotate the active trust-bundle signing key before revoking it")
		}
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.trust_signing_revocations (issuer,key_id,reason)
			SELECT issuer,key_id,$3 FROM omnitrix.trust_signing_history WHERE issuer=$1 AND key_id=$2
			ON CONFLICT DO NOTHING`, signer.issuer, keyID, reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var revoked bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.trust_signing_revocations
				WHERE issuer=$1 AND key_id=$2)`, signer.issuer, keyID).Scan(&revoked); err != nil {
				return err
			}
			if revoked {
				return nil
			}
			return errors.New("trust-bundle revocation key is unknown for the configured issuer")
		}
		return s.auditEvidenceKeyChange(ctx, tx, "evidence.trust_key_revoked", keyID, map[string]string{
			"issuer": signer.issuer, "signing_key_id": keyID, "reason": reason,
		})
	})
}

func (s server) downloadTrustRevocations(w http.ResponseWriter, r *http.Request, _ session) {
	signer := s.evidenceSigner
	if signer == nil || signer.trustKey == nil {
		problem(w, http.StatusServiceUnavailable, "Configure a dedicated trust bundle signing key.")
		return
	}
	var data []byte
	err := s.withActiveTrustSigner(r.Context(), func(ctx context.Context, tx pgx.Tx) error {
		var err error
		data, err = signer.signedTrustRevocations(ctx, tx, time.Now())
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
	w.Header().Set("X-Omnitrix-Trust-Revocations-SHA256", evidencebundle.Digest(data))
	w.Header().Set("X-Omnitrix-Trust-Signing-Key-ID", signer.trustKeyID)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="omnitrix-trust-revocations.json"`)
	_, _ = w.Write(data)
}

func (s *evidenceSigner) signedTrustRevocations(ctx context.Context, tx pgx.Tx, now time.Time) ([]byte, error) {
	rows, err := tx.Query(ctx, `SELECT key_id FROM omnitrix.trust_signing_revocations
		WHERE issuer=$1 ORDER BY key_id`, s.issuer)
	if err != nil {
		return nil, err
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	return evidencebundle.SignTrustRevocations(s.issuer, keys, s.trustKey, now)
}
