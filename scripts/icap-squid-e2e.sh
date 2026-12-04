#!/usr/bin/env bash
# End-to-end: Squid -> ICAP REQMOD -> dlpd (synthetic PAN upload).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/docker/squid-icap"

echo "Starting Squid + dlpd ICAP..."
docker compose up -d --build
trap 'docker compose down -v' EXIT

for i in $(seq 1 60); do
  curl -sf -x http://127.0.0.1:3128 http://example.com/ >/dev/null 2>&1 && break
  sleep 2
done

echo "REQMOD upload with synthetic PAN (expect block or encrypt per policy)..."
# Lab policy is monitor-only by default; body still flows — check ICAP 204/200 from service logs.
curl -sS -x http://127.0.0.1:3128 -X POST http://lab.example/upload \
  -H 'Content-Type: text/plain' \
  --data 'test PAN 4111111111111111' -o /tmp/icap-out.txt -w '%{http_code}\n' || true

docker compose logs --tail=30 dlpd
echo "ICAP Squid lab finished (inspect dlpd logs for REQMOD decisions)."