package evidencebundle

import (
	"archive/zip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
)

const (
	MaxEvidenceZIP = 80 << 20
	manifestLimit  = 256 << 10
	custodyLimit   = 8 << 20
	closureLimit   = 256 << 10
	artifactLimit  = 4 << 20
	maxArtifacts   = 32
)

var artifactPath = regexp.MustCompile(`^artifacts/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\.bin$`)

func entryLimit(name string) uint64 {
	switch name {
	case ManifestPath:
		return manifestLimit
	case SignaturePath:
		return ed25519.SignatureSize
	case ChecksumsPath:
		return 8 << 10
	case ClosurePath:
		return closureLimit
	case CustodyPath:
		return custodyLimit
	default:
		if artifactPath.MatchString(name) {
			return artifactLimit
		}
		return 0
	}
}

func readEntry(file *zip.File, limit int64) ([]byte, error) {
	if file == nil {
		return nil, errors.New("required ZIP entry is missing")
	}
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || uint64(len(data)) != file.UncompressedSize64 {
		return nil, errors.New("ZIP entry size does not match")
	}
	return data, nil
}

// Verify checks only Version 2 archives and uses the caller's independently
// trusted public key. It never extracts or executes archive members.
func Verify(path string, key ed25519.PublicKey, issuer string) (Manifest, error) {
	var empty Manifest
	if len(key) != ed25519.PublicKeySize || issuer == "" {
		return empty, errors.New("a trusted Ed25519 public key and expected issuer are required")
	}
	return verify(path, issuer, func(string) ed25519.PublicKey { return key })
}

func verify(path, issuer string, resolve func(string) ed25519.PublicKey) (Manifest, error) {
	var empty Manifest
	file, err := os.Open(path)
	if err != nil {
		return empty, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxEvidenceZIP {
		return empty, errors.New("evidence bundle must be a regular ZIP of at most 80 MiB")
	}
	return verifyArchive(file, info.Size(), issuer, resolve)
}

func verifyArchive(reader io.ReaderAt, size int64, issuer string, resolve func(string) ed25519.PublicKey) (Manifest, error) {
	var empty Manifest
	if size > MaxEvidenceZIP {
		return empty, errors.New("evidence ZIP exceeds 80 MiB")
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return empty, err
	}
	if len(archive.File) < 5 || len(archive.File) > maxArtifacts+5 {
		return empty, errors.New("evidence bundle has an unexpected number of entries")
	}
	entries := make(map[string]*zip.File, len(archive.File))
	for _, entry := range archive.File {
		limit := entryLimit(entry.Name)
		if limit == 0 || !entry.Mode().IsRegular() || entry.Method != zip.Store ||
			entry.UncompressedSize64 > limit || entry.CompressedSize64 != entry.UncompressedSize64 || entries[entry.Name] != nil {
			return empty, errors.New("bundle contains an unsupported, duplicate, or oversized entry")
		}
		entries[entry.Name] = entry
	}
	manifestBytes, err := readEntry(entries[ManifestPath], manifestLimit)
	if err != nil {
		return empty, err
	}
	signature, err := readEntry(entries[SignaturePath], ed25519.SignatureSize)
	if err != nil {
		return empty, err
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return empty, errors.New("signed manifest is invalid")
	}
	key := resolve(manifest.KeyID)
	if key == nil {
		return empty, errors.New("manifest key ID is absent from the trusted key bundle")
	}
	if !ed25519.Verify(key, manifestBytes, signature) {
		return empty, errors.New("manifest signature does not match the trusted public key")
	}
	keyID, err := KeyID(key)
	if err != nil {
		return empty, err
	}
	if manifest.Version != Version || manifest.Issuer != issuer || manifest.KeyID != keyID ||
		manifest.ClosurePath != ClosurePath || manifest.CustodyPath != CustodyPath || manifest.ChecksumsPath != ChecksumsPath ||
		len(manifest.Members) != len(entries)-3 || manifest.ID == "" || manifest.CaseID == "" || manifest.Actor == "" {
		return empty, errors.New("signed manifest version, issuer, key ID, or entry inventory does not match")
	}
	seen := make(map[string]bool, len(manifest.Members))
	for _, member := range manifest.Members {
		entry := entries[member.Path]
		if seen[member.Path] || entry == nil || slices.Contains([]string{ManifestPath, SignaturePath, ChecksumsPath}, member.Path) ||
			member.Bytes < 0 || uint64(member.Bytes) != entry.UncompressedSize64 {
			return empty, errors.New("manifest entry is missing, duplicated, or has the wrong size")
		}
		if err := verifyMember(entry, member); err != nil {
			return empty, fmt.Errorf("verify %s: %w", entry.Name, err)
		}
		seen[member.Path] = true
	}
	if !seen[ClosurePath] || !seen[CustodyPath] {
		return empty, errors.New("closure report or custody history is missing from the signed inventory")
	}
	checksums, err := readEntry(entries[ChecksumsPath], 8<<10)
	if err != nil {
		return empty, err
	}
	if string(checksums) != Checksums(manifestBytes, manifest.Members) {
		return empty, errors.New("SHA256SUMS does not match the signed manifest")
	}
	return manifest, nil
}

func verifyMember(entry *zip.File, member Member) error {
	reader, err := entry.Open()
	if err != nil {
		return err
	}
	defer reader.Close()
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(reader, member.Bytes+1))
	if err != nil {
		return err
	}
	if count != member.Bytes || hex.EncodeToString(hash.Sum(nil)) != member.SHA256 {
		return errors.New("member SHA-256 or byte count does not match")
	}
	return nil
}
