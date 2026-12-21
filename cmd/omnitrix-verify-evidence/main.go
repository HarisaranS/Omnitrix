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
	issuer := flag.String("issuer", "", "expected Omnitrix deployment issuer")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: omnitrix-verify-evidence --public-key trusted.pem --issuer deployment bundle.zip")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 || *publicPath == "" || *issuer == "" {
		flag.Usage()
		os.Exit(2)
	}
	key, err := evidencebundle.ReadPublicKey(*publicPath)
	if err != nil {
		fail(err)
	}
	manifest, err := evidencebundle.Verify(flag.Arg(0), key, *issuer)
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
