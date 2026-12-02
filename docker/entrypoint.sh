#!/bin/sh
# serve           migrate (idempotent, advisory-locked) then start the web server
# <cli command>   anything else goes to `python -m dlp.cli` (migrate, purge, verify-audit, replay, ...)
set -e
python3 -c "import os; os.makedirs(os.environ.get('DLP_DATA_DIR', '/tmp/dlp'), exist_ok=True)"
if [ "${1:-serve}" = "serve" ]; then
  if [ "${DLP_MIGRATE_ON_START:-1}" = "1" ]; then python3 -m dlp.cli migrate; fi
  if python3 -c "import gunicorn" 2>/dev/null; then
    exec python3 -m gunicorn --bind "${DLP_HOST:-0.0.0.0}:${DLP_PORT:-8080}" \
      --workers "${WEB_CONCURRENCY:-2}" --threads "${DLP_THREADS:-4}" --worker-tmp-dir /tmp \
      --timeout "${DLP_TIMEOUT:-60}" --graceful-timeout 20 --keep-alive 5 \
      --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-127.0.0.1}" "dlp.wsgi:app"
  fi
  echo '{"level":"WARNING","msg":"gunicorn not installed - falling back to the development server (test images only)"}'
  exec python3 /app/run.py
fi
exec python3 -m dlp.cli "$@"
