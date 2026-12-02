#!/usr/bin/env bash
# Start a throwaway local PostgreSQL (16+) cluster for development on 127.0.0.1:55432 with SCRAM auth.
# Usage: scripts/dev_postgres.sh [start|stop]     (creates databases dlp, dlp_test, dlp_bench)
set -euo pipefail
PGBIN="${PGBIN:-$(dirname "$(command -v pg_ctl || ls /usr/lib/postgresql/*/bin/pg_ctl | tail -1)")}"
DIR="${DLP_PG_DIR:-$PWD/data/pg}"
PORT="${DLP_PG_PORT:-55432}"
PASS="${DLP_PG_PASSWORD:-dlp-dev-pass}"
case "${1:-start}" in
  start)
    if [ ! -d "$DIR/data" ]; then
      mkdir -p "$DIR"; pw="$(mktemp)"; echo "$PASS" > "$pw"
      "$PGBIN/initdb" -D "$DIR/data" -U dlp --pwfile="$pw" --auth-local=scram-sha-256 --auth-host=scram-sha-256 -E UTF8 >/dev/null
      rm -f "$pw"
    fi
    "$PGBIN/pg_ctl" -D "$DIR/data" -o "-p $PORT -k $DIR -c listen_addresses=127.0.0.1" -l "$DIR/log.txt" -w start
    for db in dlp dlp_test dlp_bench; do
      PGPASSWORD="$PASS" "$PGBIN/psql" -h 127.0.0.1 -p "$PORT" -U dlp -d postgres -tAc \
        "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 || \
        PGPASSWORD="$PASS" "$PGBIN/createdb" -h 127.0.0.1 -p "$PORT" -U dlp "$db"
    done
    echo "export DLP_DATABASE_URL=postgresql://dlp:$PASS@127.0.0.1:$PORT/dlp"
    echo "export DLP_TEST_PG_URL=postgresql://dlp:$PASS@127.0.0.1:$PORT/dlp_test" ;;
  stop) "$PGBIN/pg_ctl" -D "$DIR/data" -w stop ;;
esac
