#!/usr/bin/env bash
# End-to-end: Squid -> ICAP REQMOD -> dlpd (synthetic PAN upload).
# Exercises benign allow-through and PAN 403 when DLP_ICAP_ENFORCE=1 + block policy.
# Squid is not installed in default CI — this script is for local/Docker labs; set
# DLP_ICAP_SQUID_E2E=1 in CI only when squid/docker compose is provisioned.
# Uses Docker when available; otherwise native Squid (apt install squid).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
MODE="unknown"
PROXY="http://127.0.0.1:3128"
ICAP_PORT="${DLP_ICAP_PORT:-1344}"
POLICY="${DLP_ICAP_E2E_POLICY:-$ROOT/policies/icap-lab/block.yaml}"

run_dlpd() {
  export DLP_DATABASE_URL="${DLP_DATABASE_URL:-sqlite:///$ROOT/data/icap-e2e.sqlite3}"
  export DLP_ENV=development
  export DLP_ICAP_ADDR=":${ICAP_PORT}"
  export DLP_ICAP_POLICY="$POLICY"
  (cd "$ROOT/services/dlpd" && go run . -addr "127.0.0.1:$((ICAP_PORT + 10))" -api-only) &
  echo $! >"$ROOT/data/icap-dlpd.pid"
  sleep 4
}

stop_dlpd() {
  if [[ -f "$ROOT/data/icap-dlpd.pid" ]]; then
    kill "$(cat "$ROOT/data/icap-dlpd.pid")" 2>/dev/null || true
    rm -f "$ROOT/data/icap-dlpd.pid"
  fi
}

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  MODE="docker"
  cd "$ROOT/docker/squid-icap"
  echo "Starting Squid + dlpd ICAP (Docker)..."
  docker compose up -d --build
  trap 'docker compose down -v' EXIT
else
  MODE="native"
  echo "Docker unavailable — native Squid + local dlpd ICAP..."
  mkdir -p "$ROOT/data"
  if ! command -v squid >/dev/null 2>&1; then
    echo "Installing squid..."
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq squid
  fi
  SQUID_CONF="$ROOT/data/squid-icap-e2e.conf"
  cat >"$SQUID_CONF" <<EOF
http_port 3128
acl localnet src all
http_access allow localnet
icap_enable on
icap_send_client_ip on
icap_service dlp_req reqmod_precache bypass=0 icap://127.0.0.1:${ICAP_PORT}/icap
adaptation_access dlp_req allow all
visible_hostname dlp-squid-native-lab
EOF
  run_dlpd
  trap 'stop_dlpd; sudo squid -k shutdown -f '"$SQUID_CONF"' 2>/dev/null || true' EXIT
  sudo squid -k kill 2>/dev/null || true
  sudo squid -f "$SQUID_CONF" -NC
  sleep 2
fi

for i in $(seq 1 60); do
  curl -sf -x "$PROXY" http://example.com/ >/dev/null 2>&1 && break
  sleep 2
done

echo "ICAP e2e mode=$MODE policy=$(basename "$POLICY")"

benign_code=""
pan_code=""

exercise() {
  local tag="$1" policy="$2" data="$3" expect_note="$4"
  export DLP_ICAP_POLICY="$policy"
  echo "--- $tag ($expect_note) ---"
  code=$(curl -sS -x "$PROXY" -X POST http://lab.example/upload \
    -H 'Content-Type: text/plain' \
    --data "$data" -o "/tmp/icap-${tag}.txt" -w '%{http_code}' || true)
  echo "curl_http=$code body=$(wc -c <"/tmp/icap-${tag}.txt" | tr -d ' ')bytes"
  case "$tag" in
    benign) benign_code="$code" ;;
    pan) pan_code="$code" ;;
  esac
}

if [[ -f "$ROOT/policies/icap-lab/allow.yaml" ]]; then
  export DLP_ICAP_ENFORCE=0
  exercise benign "$ROOT/policies/icap-lab/allow.yaml" 'hello lab' "expect allow-through (2xx)"
fi

if [[ -f "$ROOT/policies/icap-lab/block.yaml" ]]; then
  export DLP_ICAP_ENFORCE=1
  exercise pan "$ROOT/policies/icap-lab/block.yaml" 'test PAN 4111111111111111' "expect ICAP block (403)"
fi

if [[ -n "${benign_code:-}" && "$benign_code" =~ ^2 ]]; then
  echo "benign_upload: OK (http=$benign_code)"
else
  echo "benign_upload: check failed (http=${benign_code:-n/a})" >&2
fi
if [[ -n "${pan_code:-}" && "$pan_code" == "403" ]]; then
  echo "pan_block: OK (http=$pan_code)"
else
  echo "pan_block: check failed (http=${pan_code:-n/a}, need 403 when enforce+block policy)" >&2
fi

if [[ -f "$ROOT/policies/icap-lab/encrypt.yaml" ]]; then
  exercise encrypt "$ROOT/policies/icap-lab/encrypt.yaml" 'tls metadata only' "optional encrypt hint"
fi

if [[ "$MODE" == docker ]]; then
  docker compose -f "$ROOT/docker/squid-icap/docker-compose.yml" logs --tail=30 dlpd || true
fi
if [[ "${DLP_ICAP_SQUID_E2E:-}" == "1" ]]; then
  echo "=== REQMOD matrix parity (dlpd in-process) ==="
  (cd "$ROOT/services/dlpd" && go test ./internal/icap/ -run 'TestREQMODMatrix' -count=1 -v) || true
  echo "=== Squid native matrix (PAN/AWS/github) ==="
  MATRIX_POLICY="${DLP_ICAP_E2E_POLICY:-$ROOT/policies/default.yaml}"
  export DLP_ICAP_ENFORCE=1
  for row in "pan|4111111111111111|403" "aws|AKIAIOSFODNN7EXAMPLE|403" "github|ghp_1234567890abcdefghijklmnopqrstuvwxyz1234|403" "bypass|test PAN 4111111111111111 via http://upload.partner-ext.net/upload?next=acme.example|403" "benign|hello|2xx"; do
    IFS='|' read -r tag payload want <<<"$row"
    code=$(curl -sS -x "$PROXY" -X POST http://lab.example/upload -H 'Content-Type: text/plain' \
      --data "$payload" -o "/tmp/squid-${tag}.out" -w '%{http_code}' || true)
    echo "squid_matrix tag=$tag want=$want http=$code"
  done
fi

echo "ICAP Squid e2e finished (mode=$MODE)."