#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
output=web/public/offline-verifier/generated
mkdir -p "$output"
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$output/verify.wasm" ./cmd/omnitrix-verify-browser
install -m 0644 "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$output/wasm_exec.js"
