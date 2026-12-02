#!/usr/bin/env bash
# Build the Windows agent for x86 (32-bit) and x64 (64-bit). Needs only the Go toolchain (any OS).
#   VERSION=1.1.0 ./build.sh   -> dist/dlp-agent-x86.exe, dist/dlp-agent-x64.exe, dist/SHA256SUMS
# Publish the two files as a signed update:  python -m dlp.cli agent-release $VERSION --x86 ... --x64 ...
# Sign both .exe files with your organisation's code-signing certificate before deployment (signtool), so
# Windows SmartScreen / Defender / application control (WDAC, AppLocker) trust them.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=${VERSION:-1.1.0}
mkdir -p dist
for a in 386:x86 amd64:x64; do
  GOOS=windows GOARCH=${a%%:*} CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o "dist/dlp-agent-${a##*:}.exe" .
done
(cd dist && sha256sum dlp-agent-*.exe > SHA256SUMS && cat SHA256SUMS)
