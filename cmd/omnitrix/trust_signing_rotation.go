package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

var errInactiveTrustKey = errors.New("trust-bundle signing key is no longer active")

const activeTrustKeyQuery = `SELECT h.key_id FROM omnitrix.trust_signing_history h
	WHERE h.issuer=$1 AND NOT EXISTS (
		SELECT FROM omnitrix.trust_signing_history successor
		WHERE (successor.issuer,successor.previous_key_id)=(h.issuer,h.key_id)
	)`

func (s server) activateTrustSigner(ctx context.Context, previous, reason string) error {
	signer := s.evidenceSigner
	reason = strings.TrimSpace(reason)
	if previous != "" || reason != "" {
		digest, err := hex.DecodeString(previous)
		if err != nil || len(digest) != 32 || previous != strings.ToLower(previous) ||
			reason == "" || utf8.RuneCountInString(reason) > 500 {
			return errors.New("trust key rotation requires the previous fingerprint and a reason of at most 500 characters")
		}
	}
	if signer == nil || signer.trustKey == nil {
		if previous != "" {
			return errors.New("trust key rotation requires a configured trust-bundle signing key")
		}
		return nil
	}
	return pgx.BeginFunc(ctx, s.db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('omnitrix.evidence:' || $1, 0))", signer.issuer); err != nil {
			return err
		}
		var active string
		err := tx.QueryRow(ctx, activeTrustKeyQuery, signer.issuer).Scan(&active)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if active == signer.trustKeyID {
			return nil
		}
		if active != previous {
			return errors.New("configured trust key differs from the active key; confirm rotation using the active fingerprint and a reason")
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM omnitrix.trust_signing_history WHERE issuer=$1 AND key_id=$2)
			OR EXISTS(SELECT FROM omnitrix.evidence_signing_history WHERE issuer=$1 AND key_id=$2)`,
			signer.issuer, signer.trustKeyID).Scan(&used); err != nil {
			return err
		}
		if used {
			return errors.New("a previously used signing key cannot be activated as a new trust key")
		}
		action := "evidence.trust_key_rotated"
		if active == "" {
			reason = "Initial trust-bundle signing key registration"
			action = "evidence.trust_key_registered"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO omnitrix.trust_signing_history (issuer,key_id,public_key,previous_key_id,reason)
			VALUES ($1,$2,$3,nullif($4,''),$5)`, signer.issuer, signer.trustKeyID,
			[]byte(signer.trustKey.Public().(ed25519.PublicKey)), active, reason); err != nil {
			return err
		}
		return s.auditEvidenceKeyChange(ctx, tx, action, signer.trustKeyID, map[string]string{
			"issuer": signer.issuer, "previous_key_id": active, "signing_key_id": signer.trustKeyID, "reason": reason,
		})
	})
}

// Hold the issuer lock through signing and commit so rotation or revocation
// cannot change the registry during issuance.
func (s server) withActiveTrustSigner(ctx context.Context, issue func(context.Context, pgx.Tx) error) error {
	signer := s.evidenceSigner
	return pgx.BeginFunc(ctx, s.db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended('omnitrix.evidence:' || $1, 0))", signer.issuer); err != nil {
			return err
		}
		var active string
		if err := tx.QueryRow(ctx, activeTrustKeyQuery, signer.issuer).Scan(&active); err != nil {
			return err
		}
		if active != signer.trustKeyID {
			return errInactiveTrustKey
		}
		return issue(ctx, tx)
	})
}
