package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
)

func main() {
	publicPath := flag.String("public-key", "", "independently trusted Ed25519 PKIX public key (PEM)")
	bundlePath := flag.String("key-bundle", "", "independently trusted Omnitrix public key bundle (JSON)")
	issuer := flag.String("issuer", "", "expected Omnitrix deployment issuer")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: omnitrix-verify-evidence (--public-key trusted.pem | --key-bundle trusted.json) --issuer deployment bundle.zip")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 || (*publicPath == "") == (*bundlePath == "") || *issuer == "" {
		flag.Usage()
		os.Exit(2)
	}
	var manifest evidencebundle.Manifest
	var err error
	if *bundlePath != "" {
		manifest, err = evidencebundle.VerifyWithKeyBundle(flag.Arg(0), *bundlePath, *issuer)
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
