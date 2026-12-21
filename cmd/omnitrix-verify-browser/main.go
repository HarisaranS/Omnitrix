//go:build js && wasm

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"syscall/js"

	"github.com/HarisaranS/Omnitrix/internal/evidencebundle"
)

type response struct {
	Receipt evidencebundle.VerificationReceipt `json:"receipt"`
	Error   string                             `json:"error,omitempty"`
}

func main() {
	js.Global().Set("omnitrixVerifyEvidence", js.FuncOf(verify))
	select {}
}

func verify(_ js.Value, args []js.Value) any {
	manifest, fingerprint, err := verifyFiles(args)
	result := response{Receipt: evidencebundle.NewVerificationReceipt(manifest, fingerprint, err)}
	if err != nil {
		result.Error = err.Error()
	}
	encoded, _ := json.Marshal(result)
	return string(encoded)
}

func verifyFiles(args []js.Value) (evidencebundle.Manifest, string, error) {
	var empty evidencebundle.Manifest
	if len(args) != 5 {
		return empty, "", errors.New("verification inputs are missing")
	}
	issuer, expected := strings.TrimSpace(args[3].String()), strings.ToLower(strings.TrimSpace(args[4].String()))
	digest, err := hex.DecodeString(expected)
	if issuer == "" || err != nil || len(digest) != 32 {
		return empty, "", errors.New("provide the expected issuer and its current package SHA-256")
	}
	archive := args[0]
	if !archive.InstanceOf(js.Global().Get("Uint8Array")) || archive.Length() > evidencebundle.MaxEvidenceZIP {
		return empty, "", errors.New("evidence ZIP is missing or exceeds 80 MiB")
	}
	trust, err := localBytes(args[1], evidencebundle.MaxAuditorPackage)
	if err != nil {
		return empty, "", err
	}
	root, err := localBytes(args[2], 8192)
	if err != nil {
		return empty, "", err
	}
	return evidencebundle.VerifyAuditorPackageBytes(browserReader{archive}, int64(archive.Length()), trust, root, issuer, expected)
}

func localBytes(value js.Value, limit int) ([]byte, error) {
	if !value.InstanceOf(js.Global().Get("Uint8Array")) || value.Length() > limit {
		return nil, errors.New("a local file is missing or exceeds the size limit")
	}
	data := make([]byte, value.Length())
	js.CopyBytesToGo(data, value)
	return data, nil
}

// browserReader lets archive/zip read ranges without a second copy of the ZIP.
type browserReader struct{ data js.Value }

func (r browserReader) ReadAt(p []byte, offset int64) (int, error) {
	size := int64(r.data.Length())
	if offset < 0 || offset > size {
		return 0, io.EOF
	}
	end := min(size, offset+int64(len(p)))
	n := js.CopyBytesToGo(p, r.data.Call("subarray", int(offset), int(end)))
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
