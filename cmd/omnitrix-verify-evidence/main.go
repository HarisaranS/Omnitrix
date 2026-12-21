package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
)

type verificationReceipt struct {
	ExportID             *string `json:"export_id"`
	AuditorPackageSHA256 *string `json:"auditor_package_sha256"`
	SigningKeyID         *string `json:"signing_key_id"`
	Result               string  `json:"result"`
}

func main() {
	publicPath := flag.String("public-key", "", "independently trusted Ed25519 PKIX public key (PEM)")
	bundlePath := flag.String("key-bundle", "", "independently trusted Omnitrix public key bundle (JSON)")
	bundleRoot := flag.String("bundle-signing-key", "", "independently trusted Ed25519 bundle signing public key (PEM)")
	bundleDigest := flag.String("current-bundle-sha256", "", "current trust bundle SHA-256 from the trusted issuer")
	revocations := flag.String("bundle-revocations", "", "current trust signing key revocation list from the trusted issuer (JSON)")
	revocationDigest := flag.String("current-revocations-sha256", "", "current signed revocation list SHA-256 from the trusted issuer")
	revocationRoot := flag.String("revocation-signing-key", "", "current trusted revocation signing public key (defaults to --bundle-signing-key)")
	packagePath := flag.String("auditor-package", "", "current Omnitrix auditor package (JSON)")
	packageDigest := flag.String("current-package-sha256", "", "current auditor package SHA-256 from the trusted issuer")
	receipt := flag.Bool("receipt", false, "emit a JSON verification receipt in auditor package mode")
	issuer := flag.String("issuer", "", "expected Omnitrix deployment issuer")
	flag.Usage = func() {
		output := flag.CommandLine.Output()
		fmt.Fprintln(output, "Usage: omnitrix-verify-evidence --auditor-package auditor.json --bundle-signing-key root.pem --current-package-sha256 DIGEST --issuer deployment [--receipt] evidence.zip")
		fmt.Fprintln(output, "Or use --public-key for a pinned evidence key, or --key-bundle with the separate revocation list and fingerprints.")
		flag.PrintDefaults()
	}
	flag.Parse()
	separateInputs := *bundleDigest != "" || *revocations != "" || *revocationDigest != "" || *revocationRoot != ""
	packageMode := *packagePath != ""
	validPackageMode := packageMode && *publicPath == "" && *bundlePath == "" && *bundleRoot != "" && !separateInputs && validDigest(*packageDigest)
	validBundleMode := !packageMode && *packageDigest == "" && *publicPath == "" && *bundlePath != "" && *bundleRoot != "" &&
		*revocations != "" && validDigest(*bundleDigest) && validDigest(*revocationDigest)
	validPublicMode := !packageMode && *packageDigest == "" && *bundlePath == "" && *bundleRoot == "" && !separateInputs && *publicPath != ""
	if flag.NArg() != 1 || *issuer == "" || (*receipt && !validPackageMode) || !(validPackageMode || validBundleMode || validPublicMode) {
		flag.Usage()
		os.Exit(2)
	}
	var manifest evidencebundle.Manifest
	var err error
	var fingerprint string
	if packageMode {
		var root ed25519.PublicKey
		root, err = evidencebundle.ReadPublicKey(*bundleRoot)
		if err == nil {
			manifest, fingerprint, err = evidencebundle.VerifyWithAuditorPackage(flag.Arg(0), *packagePath, *issuer, strings.ToLower(*packageDigest), root)
		}
	} else if validBundleMode {
		root, readErr := evidencebundle.ReadPublicKey(*bundleRoot)
		if readErr != nil {
			fail(readErr)
		}
		listSigner := root
		if *revocationRoot != "" {
			listSigner, readErr = evidencebundle.ReadPublicKey(*revocationRoot)
			if readErr != nil {
				fail(readErr)
			}
		}
		manifest, err = evidencebundle.VerifyWithKeyBundle(flag.Arg(0), evidencebundle.TrustBundleVerification{
			Issuer: *issuer, BundlePath: *bundlePath, BundleSigner: root, BundleDigest: strings.ToLower(*bundleDigest),
			RevocationsPath: *revocations, RevocationsSigner: listSigner, RevocationsDigest: strings.ToLower(*revocationDigest),
		})
	} else {
		key, readErr := evidencebundle.ReadPublicKey(*publicPath)
		if readErr != nil {
			fail(readErr)
		}
		manifest, err = evidencebundle.Verify(flag.Arg(0), key, *issuer)
	}
	if *receipt {
		result := verificationReceipt{Result: "failed"}
		if fingerprint != "" {
			result.AuditorPackageSHA256 = &fingerprint
		}
		if err == nil {
			result.Result = "verified"
			result.ExportID = &manifest.ID
			result.SigningKeyID = &manifest.KeyID
		}
		writeJSON(result)
	} else if err == nil {
		writeJSON(manifest)
	}
	if err != nil {
		fail(err)
	}
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fail(err)
	}
}

func validDigest(value string) bool {
	digest, err := hex.DecodeString(value)
	return err == nil && len(digest) == 32
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "Evidence verification failed:", err)
	os.Exit(1)
}
