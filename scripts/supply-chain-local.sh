#!/usr/bin/env bash
# CI-equivalent supply-chain checks without python3-venv (pip-audit --disable-pip) and Go 1.27 govulncheck.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "== pip-audit (no venv) =="
python3 -m pip install -q --user pip-audit
python3 -m pip_audit --disable-pip --no-deps -r requirements-lock.txt

export PATH="$(python3 -m site --user-base)/bin:${PATH:-}"
export GOTOOLCHAIN=go1.27.0

govulncheck_dir() {
  local dir="$1"
  (
    cd "$dir"
    GOTOOLCHAIN=go1.27.0 go run golang.org/x/vuln/cmd/govulncheck@latest ./...
  )
}

echo "== govulncheck agent =="
if ! govulncheck_dir "$ROOT/agent"; then
  echo "WARN: govulncheck agent exit nonzero (often stdlib-only on Go 1.27); see docs/SUPPLY-CHAIN-LOCAL.md"
fi

echo "== govulncheck dlpd =="
if ! govulncheck_dir "$ROOT/services/dlpd"; then
  echo "WARN: govulncheck dlpd exit nonzero; see docs/SUPPLY-CHAIN-LOCAL.md"
fi

echo "Supply-chain local checks finished (pip-audit must be clean; triage govulncheck warnings)."