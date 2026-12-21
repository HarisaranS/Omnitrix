// Package evidencebundle defines and verifies signed Omnitrix case evidence ZIPs.
package evidencebundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	Version       = 2
	ManifestPath  = "manifest.json"
	SignaturePath = "manifest.sig"
	ChecksumsPath = "SHA256SUMS"
	ClosurePath   = "closure-report.json"
	CustodyPath   = "custody.json"
	keyFileLimit  = 8192
)

type Member struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type Manifest struct {
	Version         int       `json:"version"`
	Issuer          string    `json:"issuer"`
	KeyID           string    `json:"signing_key_id"`
	ID              string    `json:"export_id"`
	Tenant          string    `json:"workspace"`
	CaseID          string    `json:"case_id"`
	CaseStatus      string    `json:"case_status"`
	Actor           string    `json:"exported_by"`
	SnapshotAt      time.Time `json:"snapshot_at"`
	ClosurePath     string    `json:"closure_report"`
	ClosureRevision int       `json:"closure_revision"`
	CustodyPath     string    `json:"custody_history"`
	ChecksumsPath   string    `json:"checksums"`
	Members         []Member  `json:"members"`
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func KeyID(public ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	return Digest(der), nil
}

func readPEM(path, blockType string, private bool) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (private && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("key must be a regular file with owner-only permissions for private keys")
	}
	data, err := io.ReadAll(io.LimitReader(file, keyFileLimit+1))
	if err != nil || len(data) > keyFileLimit {
		return nil, errors.New("key file could not be read within the size limit")
	}
	return decodePEM(data, blockType)
}

func decodePEM(data []byte, blockType string) ([]byte, error) {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != blockType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("expected one PEM %s block", blockType)
	}
	return block.Bytes, nil
}

func ReadPrivateKey(path string) (ed25519.PrivateKey, error) {
	der, err := readPEM(path, "PRIVATE KEY", true)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("invalid PKCS #8 private key")
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the signing private key must be Ed25519")
	}
	return private, nil
}

func ReadPublicKey(path string) (ed25519.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY", false)
	if err != nil {
		return nil, err
	}
	return parsePublicKey(der)
}

// ParsePublicKeyPEM accepts the same pinned public key format as ReadPublicKey.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	if len(data) > keyFileLimit {
		return nil, errors.New("public key PEM exceeds the size limit")
	}
	der, err := decodePEM(data, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	return parsePublicKey(der)
}

func parsePublicKey(der []byte) (ed25519.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("invalid PKIX public key")
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the trusted public key must be Ed25519")
	}
	return public, nil
}

func Checksums(manifest []byte, members []Member) string {
	var result strings.Builder
	fmt.Fprintf(&result, "%s  %s\n", Digest(manifest), ManifestPath)
	for _, member := range members {
		fmt.Fprintf(&result, "%s  %s\n", member.SHA256, member.Path)
	}
	return result.String()
}
