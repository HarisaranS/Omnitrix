package evidencebundle

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
)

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

func VerifyWithAuditorPackage(path, packagePath, issuer, currentDigest string, root ed25519.PublicKey) (Manifest, error) {
	data, err := readTrustInput(packagePath, 3*trustInputLimit)
	if err != nil {
		return Manifest{}, err
	}
	if Digest(data) != currentDigest {
		return Manifest{}, errors.New("auditor package does not match the current fingerprint; it may have been modified or superseded")
	}
	var pack auditorPackage
	if json.Unmarshal(data, &pack) != nil || pack.Version != 1 || issuer == "" || pack.Issuer != issuer ||
		len(pack.TrustBundle) == 0 || len(pack.TrustBundle) > trustInputLimit ||
		len(pack.RevocationList) == 0 || len(pack.RevocationList) > trustInputLimit {
		return Manifest{}, errors.New("invalid auditor package or unexpected issuer")
	}
	return verifyTrustInputs(path, TrustBundleVerification{
		Issuer: issuer, BundleSigner: root, BundleDigest: pack.TrustBundleSHA256,
		RevocationsSigner: root, RevocationsDigest: pack.RevocationListSHA256,
	}, pack.TrustBundle, pack.RevocationList)
}
