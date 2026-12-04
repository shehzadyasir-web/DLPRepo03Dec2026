#!/usr/bin/env bash
# Build an unsigned .rpm wrapping dlp-agent-linux and the systemd unit (requires rpmbuild).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=${VERSION:-1.1.0}
"${ROOT}/linux/build-linux.sh"
TOP="${ROOT}/dist/rpm-${VERSION}"
rm -rf "$TOP"
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
SPEC="$TOP/SPECS/dlp-agent.spec"
TAR="$TOP/SOURCES/dlp-agent-${VERSION}.tar.gz"
STAGE="${ROOT}/dist/rpm-root"
rm -rf "$STAGE"
mkdir -p "$STAGE/usr/local/bin" "$STAGE/usr/lib/systemd/system"
install -m 0755 "${ROOT}/dist/dlp-agent-linux" "$STAGE/usr/local/bin/dlp-agent"
install -m 0644 "${ROOT}/../deploy/agent/linux/dlp-agent.service" "$STAGE/usr/lib/systemd/system/dlp-agent.service"
tar -C "$STAGE" -czf "$TAR" usr
cat > "$SPEC" <<EOF
Name: dlp-agent
Version: ${VERSION}
Release: 1%{?dist}
Summary: DLP endpoint agent
License: Proprietary
Source0: dlp-agent-${VERSION}.tar.gz
BuildArch: x86_64
AutoReqProv: no

%description
Linux endpoint agent for the DLP console.

%prep
%setup -q -c

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a usr %{buildroot}/

%files
/usr/local/bin/dlp-agent
/usr/lib/systemd/system/dlp-agent.service
EOF
rpmbuild --define "_topdir ${TOP}" -bb "$SPEC"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} "${ROOT}/dist/" \;