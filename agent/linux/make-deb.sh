#!/usr/bin/env bash
# Build an unsigned .deb wrapping dlp-agent-linux and the systemd unit.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=${VERSION:-1.1.0}
ARCH=${ARCH:-amd64}
"${ROOT}/linux/build-linux.sh"
PKG="${ROOT}/dist/dlp-agent_${VERSION}_${ARCH}"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/local/bin" "$PKG/lib/systemd/system"
install -m 0755 "${ROOT}/dist/dlp-agent-linux" "$PKG/usr/local/bin/dlp-agent"
install -m 0644 "${ROOT}/../deploy/agent/linux/dlp-agent.service" "$PKG/lib/systemd/system/dlp-agent.service"
cat > "$PKG/DEBIAN/control" <<EOF
Package: dlp-agent
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: DLP Ops <dlp-ops@example.com>
Description: DLP endpoint agent (Linux)
Depends: systemd
EOF
dpkg-deb --build "$PKG" "${ROOT}/dist/dlp-agent_${VERSION}_${ARCH}.deb"