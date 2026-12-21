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
const trustRevocationContext = "Omnitrix trust key revocation list v2\x00"

type signedTrustInput struct {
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
	return signTrustInput(keyBundleContext, KeyBundle{Version: 2, Issuer: issuer, Keys: keys,
		IssuedAt: issued, ExpiresAt: issued.Add(KeyBundleLifetime)}, signer)
}

type trustRevocations struct {
	Version   int       `json:"version"`
	Issuer    string    `json:"issuer"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	KeyIDs    []string  `json:"revoked_key_ids"`
}

func SignTrustRevocations(issuer string, keys []string, signer ed25519.PrivateKey, now time.Time) ([]byte, error) {
	issued := now.UTC().Truncate(time.Hour)
	if keys == nil {
		keys = []string{}
	}
	return signTrustInput(trustRevocationContext, trustRevocations{Version: 2, Issuer: issuer, KeyIDs: keys,
		IssuedAt: issued, ExpiresAt: issued.Add(KeyBundleLifetime)}, signer)
}

func signTrustInput(domain string, document any, signer ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedTrustInput{Payload: payload,
		Signature: ed25519.Sign(signer, append([]byte(domain), payload...))})
}

func signedPayload(data []byte, domain string, signer ed25519.PublicKey) ([]byte, bool) {
	var signed signedTrustInput
	valid := json.Unmarshal(data, &signed) == nil && len(signed.Payload) > 0 && len(signer) == ed25519.PublicKeySize &&
		ed25519.Verify(signer, append([]byte(domain), signed.Payload...), signed.Signature)
	return signed.Payload, valid
}

func validTrustWindow(issued, expiry, now time.Time) bool {
	return expiry.After(issued) && expiry.Sub(issued) <= KeyBundleLifetime &&
		!now.Before(issued) && now.Before(expiry)
}

func readTrustInput(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("trust input must be a regular JSON file within the size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("trust input exceeds the size limit")
	}
	return data, nil
}

const trustInputLimit = 1 << 20

func checkTrustRevocations(data []byte, issuer string, root, listSigner ed25519.PublicKey, currentDigest string, now time.Time) error {
	payload, valid := signedPayload(data, trustRevocationContext, listSigner)
	if !valid {
		return errors.New("trust revocation list signature does not match the trusted signing key")
	}
	var list trustRevocations
	if json.Unmarshal(payload, &list) != nil || list.Version != 2 || issuer == "" || list.Issuer != issuer || list.KeyIDs == nil {
		return errors.New("invalid signed trust revocation list or unexpected issuer")
	}
	if !validTrustWindow(list.IssuedAt, list.ExpiresAt, now) {
		return errors.New("trust revocation list is expired or outside its validity period")
	}
	if Digest(data) != currentDigest {
		return errors.New("trust revocation list does not match the current fingerprint; it may have been superseded")
	}
	rootID, err := KeyID(root)
	if err != nil {
		return err
	}
	signerID, err := KeyID(listSigner)
	if err != nil {
		return err
	}
	for _, revoked := range list.KeyIDs {
		raw, err := hex.DecodeString(revoked)
		if err != nil || len(raw) != 32 || revoked != strings.ToLower(revoked) {
			return errors.New("invalid fingerprint in trust revocation list")
		}
		if signerID == revoked {
			return errors.New("trust revocation list signing key is revoked")
		}
		if rootID == revoked {
			return errors.New("trust-bundle signing key is revoked")
		}
	}
	return nil
}

func checkKeyBundle(data []byte, issuer string, root ed25519.PublicKey, currentDigest string, now time.Time) (map[string]ed25519.PublicKey, error) {
	payload, valid := signedPayload(data, keyBundleContext, root)
	if !valid {
		return nil, errors.New("trust bundle signature does not match the trusted bundle signing key")
	}
	var bundle KeyBundle
	if json.Unmarshal(payload, &bundle) != nil || bundle.Version != 2 ||
		issuer == "" || bundle.Issuer != issuer || len(bundle.Keys) == 0 || len(bundle.Keys) > MaxTrustedKeys {
		return nil, errors.New("invalid signed trust bundle or unexpected issuer")
	}
	if !validTrustWindow(bundle.IssuedAt, bundle.ExpiresAt, now) {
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

type TrustBundleVerification struct {
	Issuer            string
	BundlePath        string
	BundleDigest      string
	BundleSigner      ed25519.PublicKey
	RevocationsPath   string
	RevocationsDigest string
	RevocationsSigner ed25519.PublicKey
}

func VerifyWithKeyBundle(path string, trust TrustBundleVerification) (Manifest, error) {
	bundle, err := readTrustInput(trust.BundlePath, trustInputLimit)
	if err != nil {
		return Manifest{}, err
	}
	revocations, err := readTrustInput(trust.RevocationsPath, trustInputLimit)
	if err != nil {
		return Manifest{}, err
	}
	return verifyTrustInputs(path, trust, bundle, revocations)
}

func verifyTrustInputs(path string, trust TrustBundleVerification, bundle, revocations []byte) (Manifest, error) {
	keys, err := verifiedTrustKeys(trust, bundle, revocations)
	if err != nil {
		return Manifest{}, err
	}
	return verify(path, trust.Issuer, func(id string) ed25519.PublicKey { return keys[id] })
}

func verifiedTrustKeys(trust TrustBundleVerification, bundle, revocations []byte) (map[string]ed25519.PublicKey, error) {
	now := time.Now()
	if err := checkTrustRevocations(revocations, trust.Issuer, trust.BundleSigner, trust.RevocationsSigner, trust.RevocationsDigest, now); err != nil {
		return nil, err
	}
	return checkKeyBundle(bundle, trust.Issuer, trust.BundleSigner, trust.BundleDigest, now)
}
