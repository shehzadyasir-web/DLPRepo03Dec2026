#!/usr/bin/env bash
# End-to-end: Squid -> ICAP REQMOD -> dlpd (synthetic PAN upload).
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

exercise() {
  local tag="$1" policy="$2" expect_note="$3"
  export DLP_ICAP_POLICY="$policy"
  echo "--- $tag ($expect_note) ---"
  code=$(curl -sS -x "$PROXY" -X POST http://lab.example/upload \
    -H 'Content-Type: text/plain' \
    --data 'test PAN 4111111111111111' -o "/tmp/icap-${tag}.txt" -w '%{http_code}' || true)
  echo "curl_http=$code body=$(wc -c <"/tmp/icap-${tag}.txt" | tr -d ' ')bytes"
}

if [[ -f "$ROOT/policies/icap-lab/block.yaml" ]]; then
  exercise block "$ROOT/policies/icap-lab/block.yaml" "expect ICAP block/adapt"
fi
if [[ -f "$ROOT/policies/icap-lab/allow.yaml" ]]; then
  exercise allow "$ROOT/policies/icap-lab/allow.yaml" "expect allow-through"
fi
if [[ -f "$ROOT/policies/icap-lab/encrypt.yaml" ]]; then
  exercise encrypt "$ROOT/policies/icap-lab/encrypt.yaml" "expect encrypt hint"
fi

if [[ "$MODE" == docker ]]; then
  docker compose -f "$ROOT/docker/squid-icap/docker-compose.yml" logs --tail=30 dlpd || true
fi
echo "ICAP Squid e2e finished (mode=$MODE)."