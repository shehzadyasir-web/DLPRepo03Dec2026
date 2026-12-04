#!/usr/bin/env bash
# Build the Linux endpoint agent binary (amd64). Stdlib only; runs on any host with Go installed.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${VERSION:-1.1.0}
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.Version=${VERSION}" -o dist/dlp-agent-linux .
(
  cd dist
  if [[ -f SHA256SUMS ]]; then
    grep -v 'dlp-agent-linux' SHA256SUMS > SHA256SUMS.tmp || true
    mv SHA256SUMS.tmp SHA256SUMS
  fi
  sha256sum dlp-agent-linux >> SHA256SUMS
  cat SHA256SUMS
)