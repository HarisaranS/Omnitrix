package evidencebundle

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
)

const MaxAuditorPackage = 3 * trustInputLimit

type auditorPackage struct {
	Version              int    `json:"version"`
	Issuer               string `json:"issuer"`
	TrustBundle          []byte `json:"trust_bundle"`
	TrustBundleSHA256    string `json:"trust_bundle_sha256"`
	RevocationList       []byte `json:"revocation_list"`
	RevocationListSHA256 string `json:"revocation_list_sha256"`
}

func MakeAuditorPackage(issuer string, bundle, revocations []byte) ([]byte, error) {
	if len(bundle) > trustInputLimit || len(revocations) > trustInputLimit {
		return nil, errors.New("auditor package contains an oversized trust input")
	}
	return json.Marshal(auditorPackage{Version: 1, Issuer: issuer,
		TrustBundle: bundle, TrustBundleSHA256: Digest(bundle),
		RevocationList: revocations, RevocationListSHA256: Digest(revocations)})
}

// VerifyWithAuditorPackage returns the SHA-256 of the bytes read even if verification fails.
func VerifyWithAuditorPackage(path, packagePath, issuer, currentDigest string, root ed25519.PublicKey) (Manifest, string, error) {
	data, err := readTrustInput(packagePath, MaxAuditorPackage)
	if err != nil {
		return Manifest{}, "", err
	}
	return verifyAuditorPackage(data, issuer, currentDigest, root, func(resolve func(string) ed25519.PublicKey) (Manifest, error) {
		return verify(path, issuer, resolve)
	})
}

// VerifyAuditorPackageBytes verifies locally supplied bytes without filesystem or network access.
func VerifyAuditorPackageBytes(archive io.ReaderAt, size int64, data, publicPEM []byte, issuer, currentDigest string) (Manifest, string, error) {
	root, err := ParsePublicKeyPEM(publicPEM)
	if err != nil {
		return Manifest{}, "", err
	}
	return verifyAuditorPackage(data, issuer, currentDigest, root, func(resolve func(string) ed25519.PublicKey) (Manifest, error) {
		return verifyArchive(archive, size, issuer, resolve)
	})
}

func verifyAuditorPackage(data []byte, issuer, currentDigest string, root ed25519.PublicKey,
	verifyEvidence func(resolve func(string) ed25519.PublicKey) (Manifest, error)) (Manifest, string, error) {
	if len(data) > MaxAuditorPackage {
		return Manifest{}, "", errors.New("auditor package exceeds 3 MiB")
	}
	fingerprint := Digest(data)
	if fingerprint != currentDigest {
		return Manifest{}, fingerprint, errors.New("auditor package does not match the current fingerprint; it may have been modified or superseded")
	}
	var pack auditorPackage
	if json.Unmarshal(data, &pack) != nil || pack.Version != 1 || issuer == "" || pack.Issuer != issuer ||
		len(pack.TrustBundle) == 0 || len(pack.TrustBundle) > trustInputLimit ||
		len(pack.RevocationList) == 0 || len(pack.RevocationList) > trustInputLimit {
		return Manifest{}, fingerprint, errors.New("invalid auditor package or unexpected issuer")
	}
	keys, err := verifiedTrustKeys(TrustBundleVerification{
		Issuer: issuer, BundleSigner: root, BundleDigest: pack.TrustBundleSHA256,
		RevocationsSigner: root, RevocationsDigest: pack.RevocationListSHA256,
	}, pack.TrustBundle, pack.RevocationList)
	if err != nil {
		return Manifest{}, fingerprint, err
	}
	manifest, err := verifyEvidence(func(id string) ed25519.PublicKey { return keys[id] })
	return manifest, fingerprint, err
}
