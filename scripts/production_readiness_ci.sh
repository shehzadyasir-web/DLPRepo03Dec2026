#!/usr/bin/env bash
# Gunicorn + PostgreSQL mixed load, worker kill, and brief DB pause. Emits docs/PERFORMANCE.md section.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PG_PORT="${DLP_CI_PG_PORT:-55432}"
export DLP_PG_ADMIN_URL="${DLP_PG_ADMIN_URL:-postgresql://dlp:dlp-dev-pass@127.0.0.1:${PG_PORT}/postgres}"
export DLP_DATABASE_URL="${DLP_DATABASE_URL:-postgresql://dlp:dlp-dev-pass@127.0.0.1:${PG_PORT}/dlp_prod_ci}"
python3 <<PY
import os
import psycopg
name = os.environ["DLP_DATABASE_URL"].rsplit("/", 1)[-1]
admin = os.environ["DLP_PG_ADMIN_URL"]
with psycopg.connect(admin, autocommit=True) as c:
    row = c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
    if not row:
        c.execute(f'CREATE DATABASE "{name}"')
PY
export DLP_ENV="${DLP_ENV:-production}"
export DLP_DEV_MODE="${DLP_DEV_MODE:-0}"
export DLP_PYTEST_STATIC_TOKENS="${DLP_PYTEST_STATIC_TOKENS:-0}"
export DLP_LOCAL_ACCOUNTS="${DLP_LOCAL_ACCOUNTS:-1}"
export DLP_EVIDENCE_KEYS="${DLP_EVIDENCE_KEYS:-$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')}"
export DLP_OCR="${DLP_OCR:-1}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-4}"
export DLP_HOST="${DLP_HOST:-127.0.0.1}"
export DLP_PORT="${DLP_PORT:-18080}"
# Release console / dlpd ports if a stale process is still bound (common during local pytest).
fuser -k "${DLP_PORT}/tcp" 2>/dev/null || true
fuser -k 8081/tcp 2>/dev/null || true
sleep 1
DATA_DIR="${DLP_DATA_DIR:-/tmp/dlp-prod-ci-$$}"
mkdir -p "$DATA_DIR"
export DLP_DATA_DIR="$DATA_DIR"
export DLP_USERS_FILE="$DATA_DIR/users.yaml"
export DLP_SAML_ACS_URL="http://${DLP_HOST}:${DLP_PORT}/api/auth/saml/acs"

python3 <<'PY' >"$DATA_DIR/saml-env.sh"
import os
from pathlib import Path
import yaml
from dlp.rbac import token_hash
from tests.fixtures.saml_signed import IDP, build_signed_response

data = Path(os.environ["DLP_DATA_DIR"])
p = Path(os.environ["DLP_USERS_FILE"])
p.write_text(yaml.safe_dump({"users": {
    "svc": {"roles": ["ingest_service"], "token_sha256": token_hash("load-svc-token")},
}}))
# One keypair for both IdP cert file and ACS body.
acs = os.environ["DLP_SAML_ACS_URL"]
b64, pem = build_signed_response("load-analyst@acme.example", "analyst", acs_url=acs)
(data / "idp-ci.pem").write_text(pem)
(data / "saml-response.b64").write_text(b64)
print(f'export DLP_SAML_IDP_ENTITY_ID="{IDP}"')
print(f'export DLP_SAML_IDP_SSO_URL="https://idp.ci.test/sso"')
print(f'export DLP_SAML_ENTITY_ID="dlp-console"')
print(f'export DLP_SAML_ROLE_MAP=\'{{"analyst": ["analyst"], "admin": ["admin"]}}\'')
print(f'export DLP_SAML_IDP_CERT_FILE="{data / "idp-ci.pem"}"')
print(f'export DLP_CI_SAML_RESPONSE_FILE="{data / "saml-response.b64"}"')
PY
# shellcheck source=/dev/null
source "$DATA_DIR/saml-env.sh"

export DLP_LOAD_TOKEN=load-svc-token

chmod +x scripts/mixed_load_benchmark.py scripts/write_performance_md.py
python3 -m dlp.cli migrate

if [[ "${DLP_SKIP_PG_FAILOVER:-0}" != "1" ]]; then
  echo "PostgreSQL service expected on port $PG_PORT"
fi

# dlpd for enforce/decide leg
(cd services/dlpd && go build -o /tmp/dlpd-prod-ci .)
/tmp/dlpd-prod-ci -addr 127.0.0.1:8081 &
DLPD_PID=$!

python3 -m gunicorn --bind "${DLP_HOST}:${DLP_PORT}" \
  --workers "$WEB_CONCURRENCY" --threads 2 --timeout 120 \
  --chdir "$ROOT" "dlp.wsgi:app" &
GUNI_PID=$!
sleep 3

cleanup() {
  kill "$GUNI_PID" 2>/dev/null || true
  kill "$DLPD_PID" 2>/dev/null || true
  wait "$GUNI_PID" 2>/dev/null || true
  wait "$DLPD_PID" 2>/dev/null || true
}
trap cleanup EXIT

export DLP_LOAD_HUMAN_TOKEN="$(python3 <<'PY'
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path
from dlp.saml_auth import clear_saml_replay_cache

clear_saml_replay_cache()
b64 = Path(os.environ["DLP_CI_SAML_RESPONSE_FILE"]).read_text().strip()
base = f"http://{os.environ['DLP_HOST']}:{os.environ['DLP_PORT']}"
body = urllib.parse.urlencode({"SAMLResponse": b64}).encode()
req = urllib.request.Request(base + "/api/auth/saml/acs", data=body, method="POST")
with urllib.request.urlopen(req, timeout=30) as r:
    print(json.load(r)["token"])
PY
)"

# Steady load (~2 min); fail CI if error rate > 1%
set +e
STEADY_JSON=$(python3 scripts/mixed_load_benchmark.py --base "http://${DLP_HOST}:${DLP_PORT}" \
  --dlpd http://127.0.0.1:8081 --duration 120 --workers 16 2>&1 | tee /tmp/mixed-load-steady.log | rg 'MIXED_LOAD_METRICS' | tail -1 | sed 's/.*MIXED_LOAD_METRICS //')
STEADY_RC=$?
set -e

# Failover: kill one gunicorn worker (master respawns) and restart PostgreSQL mid-load
WORKER_PID=$(pgrep -P "$GUNI_PID" | head -1 || true)
FAIL_START=$(date +%s.%N)
WORKER_KILLED="no"
if [[ -n "${WORKER_PID:-}" ]]; then
  kill -TERM "$WORKER_PID" 2>/dev/null || true
  WORKER_KILLED="yes"
fi

LOAD_BG_PID=""
python3 scripts/mixed_load_benchmark.py --base "http://${DLP_HOST}:${DLP_PORT}" \
  --dlpd http://127.0.0.1:8081 --duration 40 --workers 12 > /tmp/mixed-load-pg-outage.log 2>&1 &
LOAD_BG_PID=$!
sleep 3
PG_RESTARTED="no"
if [[ -n "${DLP_CI_PG_RESTART_CMD:-}" ]]; then
  bash -c "$DLP_CI_PG_RESTART_CMD" && PG_RESTARTED="yes" || PG_RESTARTED="fail"
elif command -v docker >/dev/null 2>&1; then
  PG_CTN=$(docker ps -q --filter "ancestor=postgres:16" --filter "publish=${PG_PORT}" | head -1)
  if [[ -n "$PG_CTN" ]]; then
    docker restart "$PG_CTN" >/dev/null && PG_RESTARTED="yes" || PG_RESTARTED="fail"
  fi
fi
for _ in $(seq 1 60); do
  if python3 -c "import psycopg; psycopg.connect('${DLP_DATABASE_URL}').close()" 2>/dev/null; then
    break
  fi
  sleep 1
done
wait "$LOAD_BG_PID" 2>/dev/null || true

# Brief load sample during worker recycle + DB restart
OUTAGE_JSON=$(python3 scripts/mixed_load_benchmark.py --base "http://${DLP_HOST}:${DLP_PORT}" \
  --dlpd http://127.0.0.1:8081 --duration 25 --workers 12 2>&1 | tee /tmp/mixed-load-outage.log | rg 'MIXED_LOAD_METRICS' | tail -1 | sed 's/.*MIXED_LOAD_METRICS //' || echo '{}')
FAIL_END=$(date +%s.%N)
RECOVERY_MS=$(python3 -c "print(round((${FAIL_END}-${FAIL_START})*1000))")

# Recovery steady sample
RECOV_JSON=$(python3 scripts/mixed_load_benchmark.py --base "http://${DLP_HOST}:${DLP_PORT}" \
  --dlpd http://127.0.0.1:8081 --duration 30 --workers 12 2>&1 | tee /tmp/mixed-load-recovery.log | rg 'MIXED_LOAD_METRICS' | tail -1 | sed 's/.*MIXED_LOAD_METRICS //')

python3 scripts/write_performance_md.py \
  --steady "$STEADY_JSON" --outage "$OUTAGE_JSON" --recovery "$RECOV_JSON" \
  --worker-killed "$WORKER_KILLED" --recovery-ms "$RECOVERY_MS" \
  --gunicorn-workers "$WEB_CONCURRENCY" --database-url "$DLP_DATABASE_URL" \
  --pg-restarted "${PG_RESTARTED:-skipped}"
echo "PG_RESTARTED=${PG_RESTARTED:-skipped}"
echo "SAML_ACS_TOKEN_LEN=${#DLP_LOAD_HUMAN_TOKEN}"

exit "$STEADY_RC"