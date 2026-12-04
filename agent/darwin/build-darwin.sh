#!/usr/bin/env bash
# Cross-compile macOS agent binaries (amd64 + arm64). Unsigned; no CGO.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${VERSION:-1.1.0}
mkdir -p dist
for pair in amd64:amd64 arm64:arm64; do
  arch=${pair%%:*}
  tag=${pair##*:}
  CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION}" -o "dist/dlp-agent-darwin-${tag}" .
done
(
  cd dist
  if [[ -f SHA256SUMS ]]; then
    grep -v 'dlp-agent-darwin' SHA256SUMS > SHA256SUMS.tmp || true
    mv SHA256SUMS.tmp SHA256SUMS
  fi
  sha256sum dlp-agent-darwin-* >> SHA256SUMS
  cat SHA256SUMS
)