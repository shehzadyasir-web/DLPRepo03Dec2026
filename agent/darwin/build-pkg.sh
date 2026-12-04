#!/usr/bin/env bash
# Build an unsigned macOS .pkg (no signing certificate required; not notarized).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=${VERSION:-1.1.0}
ARCH=${ARCH:-arm64}
"${ROOT}/darwin/build-darwin.sh"
BIN="${ROOT}/dist/dlp-agent-darwin-${ARCH}"
PKGROOT="${ROOT}/dist/pkgroot-${VERSION}"
IDENTIFIER=${PKG_IDENTIFIER:-com.example.dlp-agent}
rm -rf "$PKGROOT"
mkdir -p "$PKGROOT/usr/local/bin" "$PKGROOT/Library/LaunchDaemons"
install -m 0755 "$BIN" "$PKGROOT/usr/local/bin/dlp-agent"
install -m 0644 "${ROOT}/../deploy/agent/darwin/com.example.dlp-agent.plist" \
  "$PKGROOT/Library/LaunchDaemons/com.example.dlp-agent.plist"
OUT="${ROOT}/dist/dlp-agent-${VERSION}-darwin-${ARCH}.pkg"
pkgbuild --root "$PKGROOT" --identifier "$IDENTIFIER" --version "$VERSION" "$OUT"
echo "unsigned pkg: $OUT (sign with productsign + notarize for production)"