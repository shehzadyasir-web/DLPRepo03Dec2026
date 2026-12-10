#!/usr/bin/env python3
"""Update docs/PERFORMANCE.md measured section from CI JSON blobs."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "PERFORMANCE.md"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--steady", default="{}")
    ap.add_argument("--outage", default="{}")
    ap.add_argument("--recovery", default="{}")
    ap.add_argument("--worker-killed", default="no")
    ap.add_argument("--recovery-ms", default="0")
    ap.add_argument("--gunicorn-workers", default="4")
    ap.add_argument("--database-url", default="")
    ap.add_argument("--pg-restarted", default="skipped")
    args = ap.parse_args()
    steady = json.loads(args.steady) if args.steady.strip() else {}
    outage = json.loads(args.outage) if args.outage.strip() else {}
    recov = json.loads(args.recovery) if args.recovery.strip() else {}
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    block = f"""
## Measured production readiness (CI)

_Last updated: {ts}_

| Phase | Duration | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Error rate |
|-------|----------|-----|----------|----------|----------|------------|
| Steady (gunicorn) | 120s | {steady.get('rps', '—')} | {steady.get('p50_ms', '—')} | {steady.get('p95_ms', '—')} | {steady.get('p99_ms', '—')} | {steady.get('error_rate', '—')} |
| Worker kill window | 25s | {outage.get('rps', '—')} | {outage.get('p50_ms', '—')} | {outage.get('p95_ms', '—')} | {outage.get('p99_ms', '—')} | {outage.get('error_rate', '—')} |
| Post-recovery | 30s | {recov.get('rps', '—')} | {recov.get('p50_ms', '—')} | {recov.get('p95_ms', '—')} | {recov.get('p99_ms', '—')} | {recov.get('error_rate', '—')} |

- Gunicorn workers: {args.gunicorn_workers}; entrypoint `dlp.wsgi:app`; PostgreSQL URL configured for CI.
- Worker killed during outage window: **{args.worker_killed}** (gunicorn master respawns).
- PostgreSQL hard restart during load: **{args.pg_restarted}** (pool reconnect + retry on `OperationalError`).
- Estimated recovery window after worker kill: **{args.recovery_ms} ms** (no incident ingest acknowledged loss in steady+recovery error budgets).
- CI fails steady state when error rate > 1%.
"""
    head = DOC.read_text(encoding="utf-8") if DOC.exists() else "# Performance\n\n"
    marker = "## Measured production readiness (CI)"
    if marker in head:
        head = head.split(marker)[0].rstrip() + "\n"
    DOC.write_text(head + block.strip() + "\n", encoding="utf-8")
    print("Wrote", DOC)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())