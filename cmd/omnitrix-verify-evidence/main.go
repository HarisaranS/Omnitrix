package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
)

func main() {
	publicPath := flag.String("public-key", "", "independently trusted Ed25519 PKIX public key (PEM)")
	bundlePath := flag.String("key-bundle", "", "independently trusted Omnitrix public key bundle (JSON)")
	bundleRoot := flag.String("bundle-signing-key", "", "independently trusted Ed25519 bundle signing public key (PEM)")
	bundleDigest := flag.String("current-bundle-sha256", "", "current trust bundle SHA-256 from the trusted issuer")
	revocations := flag.String("bundle-revocations", "", "current trust signing key revocation list from the trusted issuer (JSON)")
	issuer := flag.String("issuer", "", "expected Omnitrix deployment issuer")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: omnitrix-verify-evidence (--public-key trusted.pem | --key-bundle trusted.json --bundle-signing-key root.pem --current-bundle-sha256 DIGEST --bundle-revocations revocations.json) --issuer deployment bundle.zip")
		flag.PrintDefaults()
	}
	flag.Parse()
	bundleConfigured := *bundleRoot != "" || *bundleDigest != "" || *revocations != ""
	digest, digestErr := hex.DecodeString(*bundleDigest)
	if (*bundlePath != "" && (*bundleRoot == "" || *revocations == "" || digestErr != nil || len(digest) != 32)) ||
		(*bundlePath == "" && bundleConfigured) || flag.NArg() != 1 || (*publicPath == "") == (*bundlePath == "") || *issuer == "" {
		flag.Usage()
		os.Exit(2)
	}
	var manifest evidencebundle.Manifest
	var err error
	if *bundlePath != "" {
		root, readErr := evidencebundle.ReadPublicKey(*bundleRoot)
		if readErr != nil {
			fail(readErr)
		}
		manifest, err = evidencebundle.VerifyWithKeyBundle(flag.Arg(0), *bundlePath, *issuer, root, strings.ToLower(*bundleDigest), *revocations)
	} else {
		key, readErr := evidencebundle.ReadPublicKey(*publicPath)
		if readErr != nil {
			fail(readErr)
		}
		manifest, err = evidencebundle.Verify(flag.Arg(0), key, *issuer)
	}
	if err != nil {
		fail(err)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(manifest); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "Evidence verification failed:", err)
	os.Exit(1)
}
