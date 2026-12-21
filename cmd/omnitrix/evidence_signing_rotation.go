package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
	"github.com/jackc/pgx/v5"
)

var errInactiveEvidenceKey = errors.New("evidence signing key is no longer active")

func (s server) activateEvidenceSigner(ctx context.Context, previous, reason string) error {
	signer := s.evidenceSigner
	reason = strings.TrimSpace(reason)
	digest, hexErr := hex.DecodeString(previous)
	if (previous != "" || reason != "") && (hexErr != nil || len(digest) != 32 ||
		previous != strings.ToLower(previous) || reason == "" || utf8.RuneCountInString(reason) > 500) {
		return errors.New("evidence rotation requires the previous key fingerprint and a reason of at most 500 characters")
	}
	if signer == nil {
		if previous != "" {
			return errors.New("evidence rotation requires a configured signing key")
		}
		return nil
	}
	return pgx.BeginFunc(ctx, s.db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('omnitrix.evidence:' || $1, 0))", signer.issuer); err != nil {
			return err
		}
		var usedAsTrustKey bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.trust_signing_history
			WHERE issuer=$1 AND key_id=$2)`, signer.issuer, signer.keyID).Scan(&usedAsTrustKey); err != nil {
			return err
		}
		if usedAsTrustKey {
			return errors.New("a trust-bundle signing key cannot sign case evidence")
		}
		var active string
		err := tx.QueryRow(ctx, "SELECT key_id FROM omnitrix.evidence_signing_active WHERE issuer=$1", signer.issuer).Scan(&active)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if active == signer.keyID {
			return nil
		}
		if active != previous {
			return errors.New("configured evidence key differs from the active key; confirm rotation using the active fingerprint and a reason")
		}
		var count int
		var alreadyUsed bool
		if err := tx.QueryRow(ctx, `SELECT count(*),coalesce(bool_or(key_id=$2),false)
			FROM omnitrix.evidence_signing_history WHERE issuer=$1`, signer.issuer, signer.keyID).Scan(&count, &alreadyUsed); err != nil {
			return err
		}
		if alreadyUsed || count >= evidencebundle.MaxTrustedKeys {
			return errors.New("evidence key was already activated or the trust registry is full")
		}
		action := "evidence.signing_key_rotated"
		if active == "" {
			reason = "Initial signing key registration"
			action = "evidence.signing_key_registered"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.evidence_signing_history (issuer,key_id,public_key,previous_key_id,reason)
			VALUES ($1,$2,$3,nullif($4,''),$5)`, signer.issuer, signer.keyID, []byte(signer.key.Public().(ed25519.PublicKey)), active, reason); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.evidence_signing_active (issuer,key_id) VALUES ($1,$2)
			ON CONFLICT (issuer) DO UPDATE SET key_id=excluded.key_id`, signer.issuer, signer.keyID); err != nil {
			return err
		}
		return s.auditEvidenceKeyChange(ctx, tx, action, signer.keyID, map[string]string{
			"issuer": signer.issuer, "previous_key_id": active, "signing_key_id": signer.keyID, "reason": reason,
		})
	})
}

func (s server) revokeEvidenceKey(ctx context.Context, keyID, reason string) error {
	reason = strings.TrimSpace(reason)
	if keyID == "" && reason == "" {
		return nil
	}
	digest, err := hex.DecodeString(keyID)
	if s.evidenceSigner == nil || err != nil || len(digest) != 32 ||
		keyID != strings.ToLower(keyID) || reason == "" || utf8.RuneCountInString(reason) > 500 {
		return errors.New("evidence revocation requires a configured signer, a key fingerprint, and a reason of at most 500 characters")
	}
	issuer := s.evidenceSigner.issuer
	return pgx.BeginFunc(ctx, s.db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('omnitrix.evidence:' || $1, 0))", issuer); err != nil {
			return err
		}
		if err := s.evidenceSigner.lockActive(ctx, tx); err != nil {
			return err
		}
		if keyID == s.evidenceSigner.keyID {
			return errors.New("rotate the active signing key before revoking it")
		}
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.evidence_signing_history
			WHERE issuer=$1 AND key_id=$2)`, issuer, keyID).Scan(&known); err != nil {
			return err
		}
		if !known {
			return errors.New("evidence revocation key is unknown for the configured issuer")
		}
		result, err := tx.Exec(ctx, `INSERT INTO omnitrix.evidence_signing_revocations (issuer,key_id,reason)
			VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, issuer, keyID, reason)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		return s.auditEvidenceKeyChange(ctx, tx, "evidence.signing_key_revoked", keyID, map[string]string{
			"issuer": issuer, "signing_key_id": keyID, "reason": reason,
		})
	})
}

func (s server) auditEvidenceKeyChange(ctx context.Context, tx pgx.Tx, action, keyID string, details map[string]string) error {
	for _, tenant := range s.config.Tenants {
		if _, err := tx.Exec(ctx, "SELECT set_config('omnitrix.tenant', $1, true)", tenant); err != nil {
			return err
		}
		if err := audit(ctx, tx, tenant, "deployment:signing-key", action, keyID, details); err != nil {
			return err
		}
	}
	return nil
}

func (s *evidenceSigner) lockActive(ctx context.Context, tx pgx.Tx) error {
	// Hold the active row through export commit so rotation cannot overtake a release.
	var active string
	err := tx.QueryRow(ctx, "SELECT key_id FROM omnitrix.evidence_signing_active WHERE issuer=$1 FOR SHARE", s.issuer).Scan(&active)
	if err != nil {
		return err
	}
	if active != s.keyID {
		return errInactiveEvidenceKey
	}
	return nil
}

func (s server) downloadEvidenceKeys(w http.ResponseWriter, r *http.Request, _ session) {
	if s.evidenceSigner == nil || s.evidenceSigner.trustKey == nil {
		problem(w, http.StatusServiceUnavailable, "Configure a dedicated trust bundle signing key.")
		return
	}
	signer := s.evidenceSigner
	issuer := signer.issuer
	var data []byte
	err := pgx.BeginFunc(r.Context(), s.db.pool, func(tx pgx.Tx) error {
		ctx := r.Context()
		// Serialize issuance with both trust-key changes and evidence key revocation.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended('omnitrix.evidence:' || $1, 0))", issuer); err != nil {
			return err
		}
		var active string
		if err := tx.QueryRow(ctx, activeTrustKeyQuery, issuer).Scan(&active); err != nil {
			return err
		}
		if active != signer.trustKeyID {
			return errInactiveTrustKey
		}
		rows, err := tx.Query(ctx, `SELECT key_id,public_key FROM omnitrix.evidence_signing_history
			WHERE issuer=$1 AND NOT EXISTS (
				SELECT FROM omnitrix.evidence_signing_revocations r
				WHERE (r.issuer,r.key_id)=(evidence_signing_history.issuer,evidence_signing_history.key_id)
			) ORDER BY key_id`, issuer)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[evidencebundle.TrustedKey])
		if err != nil {
			return err
		}
		data, err = evidencebundle.SignKeyBundle(issuer, keys, signer.trustKey, time.Now())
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
	w.Header().Set("X-Omnitrix-Trust-Bundle-SHA256", evidencebundle.Digest(data))
	w.Header().Set("X-Omnitrix-Trust-Signing-Key-ID", signer.trustKeyID)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="omnitrix-evidence-keys.json"`)
	_, _ = w.Write(data)
}
