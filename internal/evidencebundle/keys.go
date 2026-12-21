package evidencebundle

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
)

const MaxTrustedKeys = 4096

type TrustedKey struct {
	ID        string `json:"id"`
	PublicKey []byte `json:"public_key"`
}

// KeyBundle is a separately distributed trust input. PublicKey holds the
// raw Ed25519 public key, encoded as base64 by JSON.
type KeyBundle struct {
	Version int          `json:"version"`
	Issuer  string       `json:"issuer"`
	Keys    []TrustedKey `json:"keys"`
}

func readKeyBundle(path, issuer string) (map[string]ed25519.PublicKey, error) {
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
		return nil, errors.New("trusted key bundle must be a regular JSON file of at most 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	var bundle KeyBundle
	if len(data) > limit || json.Unmarshal(data, &bundle) != nil || bundle.Version != 1 ||
		issuer == "" || bundle.Issuer != issuer || len(bundle.Keys) == 0 || len(bundle.Keys) > MaxTrustedKeys {
		return nil, errors.New("invalid trusted key bundle or unexpected issuer")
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

func VerifyWithKeyBundle(path, keyPath, issuer string) (Manifest, error) {
	keys, err := readKeyBundle(keyPath, issuer)
	if err != nil {
		return Manifest{}, err
	}
	return verify(path, issuer, func(id string) ed25519.PublicKey { return keys[id] })
}
