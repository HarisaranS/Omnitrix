package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type identityStore struct {
	pool  *pgxpool.Pool
	scope string
}

var errIdentityCapacity = errors.New("identity capacity reached")

func identityDigest(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

func (s identityStore) transaction(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('omnitrix.identity',$1,true)`, s.scope); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s identityStore) mutation(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.transaction(ctx, func(tx pgx.Tx) error {
		// Serialize capacity accounting across all replicas in this identity scope.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,7))`, s.scope); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s identityStore) createFlow(ctx context.Context, token string, flow loginFlow) error {
	return s.mutation(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM omnitrix.oidc_flows WHERE scope=$1 AND expires_at<=clock_timestamp()`, s.scope); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.oidc_flows (scope,token_digest,return_to,nonce,verifier,expires_at)
			SELECT $1,$2,$3,$4,$5,$6 WHERE (SELECT count(*) FROM omnitrix.oidc_flows WHERE scope=$1)<2048`,
			s.scope, identityDigest(token), flow.returnTo, flow.nonce, flow.verifier, flow.expires)
		if err == nil && tag.RowsAffected() == 0 {
			return errIdentityCapacity
		}
		return err
	})
}

func (s identityStore) consumeFlow(ctx context.Context, token string) (loginFlow, error) {
	var flow loginFlow
	err := s.transaction(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `DELETE FROM omnitrix.oidc_flows WHERE scope=$1 AND token_digest=$2 AND expires_at>clock_timestamp()
			RETURNING return_to,nonce,verifier,expires_at`, s.scope, identityDigest(token)).
			Scan(&flow.returnTo, &flow.nonce, &flow.verifier, &flow.expires)
	})
	return flow, err
}

func (s identityStore) createSession(ctx context.Context, token, subject, previous string, expires time.Time) error {
	return s.mutation(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM omnitrix.oidc_sessions WHERE scope=$1 AND
			(expires_at<=clock_timestamp() OR token_digest=$2)`, s.scope, identityDigest(previous)); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO omnitrix.oidc_sessions (scope,token_digest,subject,expires_at)
			SELECT $1,$2,$3,$4 WHERE (SELECT count(*) FROM omnitrix.oidc_sessions WHERE scope=$1)<10000`,
			s.scope, identityDigest(token), subject, expires)
		if err == nil && tag.RowsAffected() == 0 {
			return errIdentityCapacity
		}
		return err
	})
}

func (s identityStore) subject(ctx context.Context, token string) (string, error) {
	var subject string
	err := s.transaction(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT subject FROM omnitrix.oidc_sessions
			WHERE scope=$1 AND token_digest=$2 AND expires_at>clock_timestamp()`, s.scope, identityDigest(token)).Scan(&subject)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return subject, err
}

func (s identityStore) revoke(ctx context.Context, token string) error {
	return s.transaction(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM omnitrix.oidc_sessions WHERE scope=$1 AND token_digest=$2`, s.scope, identityDigest(token))
		return err
	})
}
