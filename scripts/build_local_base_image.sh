#!/usr/bin/env bash
# OFFLINE TEST AID ONLY - not used for real deployments.
# Assembles a minimal "python + dependencies" base image from the host's own Python installation, for
# environments where Docker Hub is unreachable. It lets the real Dockerfile be built and run with:
#   docker build --build-arg BASE_IMAGE=dlp-localbase:test --build-arg INSTALL_DEPS=0 -t dlp:test .
# Real builds use the default python:3.12-slim base and install requirements-prod.txt (incl. gunicorn, psycopg).
set -euo pipefail
PY="$(readlink -f "$(command -v python3)")"
WORK="$(mktemp -d)"; ROOTFS="$WORK/rootfs"; mkdir -p "$ROOTFS"
trap 'rm -rf "$WORK"' EXIT

pyver="$("$PY" -c 'import sys;print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
stdlib="$("$PY" -c 'import sysconfig;print(sysconfig.get_paths()["stdlib"])')"
pkgs="flask werkzeug jinja2 markupsafe itsdangerous click blinker cryptography cffi yaml _yaml jwt"

# interpreter + stdlib (without site-packages / tests)
mkdir -p "$ROOTFS/usr/local/bin" "$ROOTFS$stdlib" "$ROOTFS/usr/local/lib/python$pyver/site-packages" "$ROOTFS/tmp" "$ROOTFS/bin"
cp "$PY" "$ROOTFS/usr/local/bin/python$pyver"
ln -s "python$pyver" "$ROOTFS/usr/local/bin/python3"; ln -s "python$pyver" "$ROOTFS/usr/local/bin/python"
(cd "$stdlib" && tar --exclude=site-packages --exclude=dist-packages --exclude=test --exclude=tests --exclude=idlelib --exclude=tkinter \
   --exclude='__pycache__' -cf - .) | (cd "$ROOTFS$stdlib" && tar -xf -)
# third-party packages
for m in $pkgs; do
  src="$("$PY" -c "import $m,os;print(os.path.dirname($m.__file__))")"
  cp -r "$src" "$ROOTFS/usr/local/lib/python$pyver/site-packages/"
done
for d in flask werkzeug jinja2 markupsafe itsdangerous click blinker cryptography cffi pyyaml pyjwt; do
  cp -r "$("$PY" -c "import importlib.metadata as m;print(m.distribution('$d')._path)")" \
    "$ROOTFS/usr/local/lib/python$pyver/site-packages/"
done
cp "$("$PY" -c 'import _cffi_backend;print(_cffi_backend.__file__)')" "$ROOTFS/usr/local/lib/python$pyver/site-packages/"
# a POSIX shell for RUN / entrypoint
cp "$(readlink -f /bin/dash)" "$ROOTFS/bin/sh"
# shared libraries needed by everything we copied
libs="$( (find "$ROOTFS" -type f \( -name '*.so*' -o -path '*/bin/*' \) -print0 | xargs -0 ldd 2>/dev/null || true) \
  | awk '/=> \//{print $3} /^\t\/lib/{print $1}' | grep -v "^$ROOTFS" | sort -u)"
for lib in $libs; do mkdir -p "$ROOTFS$(dirname "$lib")"; cp -L "$lib" "$ROOTFS$lib"; done
mkdir -p "$ROOTFS/lib64"; cp -L /lib64/ld-linux-x86-64.so.2 "$ROOTFS/lib64/"
mkdir -p "$ROOTFS/etc/ssl/certs"; cp -L /etc/ssl/certs/ca-certificates.crt "$ROOTFS/etc/ssl/certs/" 2>/dev/null || true
printf 'root:x:0:0::/root:/bin/sh\ndlp:x:10001:10001::/tmp:/bin/sh\n' > "$ROOTFS/etc/passwd"
printf 'root:x:0:\ndlp:x:10001:\n' > "$ROOTFS/etc/group"
chmod 1777 "$ROOTFS/tmp"
tar -C "$ROOTFS" -c . | docker import \
  -c 'ENV PATH=/usr/local/bin:/bin LANG=C.UTF-8' -c 'CMD ["python3"]' - dlp-localbase:test
docker run --rm dlp-localbase:test python3 -c "import flask, cryptography, yaml, jwt; print('local base OK')"
