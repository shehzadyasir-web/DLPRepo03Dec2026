#!/usr/bin/env bash
# Measure CPU/IO while tailing ~100 MB/hour growth (~28 KiB/s for 120 s).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$(mktemp -d)"
LOG="$DIR/grow.log"
trap 'rm -rf "$DIR"' EXIT
echo baseline >"$LOG"
GROW_PID=""
(
  for _ in $(seq 1 120); do
    dd if=/dev/zero bs=28672 count=1 status=none >>"$LOG" 2>/dev/null || python3 -c "open('$LOG','ab').write(b'x'*28672+b'\n')"
    sleep 1
  done
) &
GROW_PID=$!
START=$(date +%s)
TIMEFORMAT='elapsed_sec %R user_cpu %U sys_cpu %S'
{ time python3 - <<PY
import os, sys, time
from pathlib import Path
sys.path.insert(0, "$ROOT")
from dlp.log_monitor import LogMonitorService

class S:
    def audit(self, *a, **k): pass
calls = []
pol = type("P", (), {"raw": {"endpoint": {"log_monitor": {"enabled": True, "paths": ["$LOG"]}}}})()
lm = LogMonitorService(S(), lambda: pol, Path("$DIR"), ingest_cb=lambda *a: calls.append(1))
t0 = time.time()
while time.time() - t0 < 125:
    lm.tick()
    time.sleep(0.5)
print("ingest_events", len(calls))
print("log_bytes", os.path.getsize("$LOG"))
PY
} 2>&1
wait "$GROW_PID" || true
echo "wall_seconds $(( $(date +%s) - START ))"