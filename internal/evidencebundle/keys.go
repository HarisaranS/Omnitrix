package evidencebundle

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

const MaxTrustedKeys = 4096
const KeyBundleLifetime = 24 * time.Hour
const keyBundleContext = "Omnitrix auditor trust bundle v2\x00"

type signedKeyBundle struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type TrustedKey struct {
	ID        string `json:"id"`
	PublicKey []byte `json:"public_key"`
}

// KeyBundle is a separately distributed trust input. PublicKey holds the
// raw Ed25519 public key, encoded as base64 by JSON.
type KeyBundle struct {
	Version   int          `json:"version"`
	IssuedAt  time.Time    `json:"issued_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	Issuer    string       `json:"issuer"`
	Keys      []TrustedKey `json:"keys"`
}

// SignKeyBundle signs the exact payload bytes with the deployment trust key.
func SignKeyBundle(issuer string, keys []TrustedKey, signer ed25519.PrivateKey, now time.Time) ([]byte, error) {
	issued := now.UTC().Truncate(time.Hour)
	payload, err := json.Marshal(KeyBundle{Version: 2, Issuer: issuer, Keys: keys,
		IssuedAt: issued, ExpiresAt: issued.Add(KeyBundleLifetime)})
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedKeyBundle{Payload: payload,
		Signature: ed25519.Sign(signer, append([]byte(keyBundleContext), payload...))})
}

type TrustRevocations struct {
	Version int      `json:"version"`
	Issuer  string   `json:"issuer"`
	KeyIDs  []string `json:"revoked_key_ids"`
}

func readTrustInput(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("trust input must be a regular JSON file of at most 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("trust input exceeds the size limit")
	}
	return data, nil
}

func CheckTrustRevocations(path, issuer string, root ed25519.PublicKey) error {
	data, err := readTrustInput(path)
	if err != nil {
		return err
	}
	var list TrustRevocations
	if json.Unmarshal(data, &list) != nil || list.Version != 1 || issuer == "" || list.Issuer != issuer || list.KeyIDs == nil {
		return errors.New("invalid trust revocation list or unexpected issuer")
	}
	id, err := KeyID(root)
	if err != nil {
		return err
	}
	for _, revoked := range list.KeyIDs {
		raw, err := hex.DecodeString(revoked)
		if err != nil || len(raw) != 32 || revoked != strings.ToLower(revoked) {
			return errors.New("invalid fingerprint in trust revocation list")
		}
		if id == revoked {
			return errors.New("trust-bundle signing key is revoked")
		}
	}
	return nil
}

func readKeyBundle(path, issuer string, root ed25519.PublicKey, currentDigest string, now time.Time) (map[string]ed25519.PublicKey, error) {
	data, err := readTrustInput(path)
	if err != nil {
		return nil, err
	}
	var signed signedKeyBundle
	if json.Unmarshal(data, &signed) != nil || len(signed.Payload) == 0 || len(root) != ed25519.PublicKeySize ||
		!ed25519.Verify(root, append([]byte(keyBundleContext), signed.Payload...), signed.Signature) {
		return nil, errors.New("trust bundle signature does not match the trusted bundle signing key")
	}
	var bundle KeyBundle
	if json.Unmarshal(signed.Payload, &bundle) != nil || bundle.Version != 2 ||
		issuer == "" || bundle.Issuer != issuer || len(bundle.Keys) == 0 || len(bundle.Keys) > MaxTrustedKeys {
		return nil, errors.New("invalid signed trust bundle or unexpected issuer")
	}
	if !bundle.ExpiresAt.After(bundle.IssuedAt) || bundle.ExpiresAt.Sub(bundle.IssuedAt) > KeyBundleLifetime ||
		now.Before(bundle.IssuedAt) || !now.Before(bundle.ExpiresAt) {
		return nil, errors.New("trust bundle is expired or outside its validity period")
	}
	if Digest(data) != currentDigest {
		return nil, errors.New("trust bundle does not match the current fingerprint; it may have been superseded")
	}
	keys := make(map[string]ed25519.PublicKey, len(bundle.Keys))
	for _, entry := range bundle.Keys {
		key := ed25519.PublicKey(entry.PublicKey)
		if len(key) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key in trusted key bundle")
		}
		fingerprint, err := KeyID(key)
		if err != nil || fingerprint != entry.ID || keys[entry.ID] != nil {
			return nil, errors.New("invalid or duplicate key fingerprint in trusted key bundle")
		}
		keys[entry.ID] = key
	}
	return keys, nil
}

func VerifyWithKeyBundle(path, keyPath, issuer string, root ed25519.PublicKey, currentDigest, revocations string) (Manifest, error) {
	if err := CheckTrustRevocations(revocations, issuer, root); err != nil {
		return Manifest{}, err
	}
	keys, err := readKeyBundle(keyPath, issuer, root, currentDigest, time.Now())
	if err != nil {
		return Manifest{}, err
	}
	return verify(path, issuer, func(id string) ed25519.PublicKey { return keys[id] })
}
