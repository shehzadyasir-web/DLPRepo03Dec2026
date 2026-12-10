# Performance and production readiness

Production serving uses **gunicorn** (`dlp.wsgi:app`) with PostgreSQL. Local development may use `python run.py`.

The **production-readiness** CI job runs `scripts/production_readiness_ci.sh`:

- Gunicorn with multiple workers (not the Flask dev server)
- ~2 minute mixed load (`scripts/mixed_load_benchmark.py`): ingest, incidents list, `dlpd` `/api/enforce/decide`
- Worker kill + short outage/recovery sampling
- Fails when steady-state error rate exceeds **1%**

Measured numbers are written to the section **Measured production readiness (CI)** below by `scripts/write_performance_md.py`.

## Measured production readiness (CI)

_Last updated: 2026-12-10T12:55:10Z_

| Phase | Duration | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Error rate |
|-------|----------|-----|----------|----------|----------|------------|
| Steady (gunicorn) | 120s | 91.34 | 142.23 | 524.91 | 682.89 | 0.0 |
| Worker kill window | 25s | 89.9 | 107.24 | 388.16 | 504.08 | 0.0 |
| Post-recovery | 30s | 91.29 | 97.01 | 378.61 | 513.52 | 0.0 |

- Gunicorn workers: 4; entrypoint `dlp.wsgi:app`; PostgreSQL URL configured for CI.
- Worker killed during outage window: **yes** (gunicorn master respawns).
- PostgreSQL hard restart during load: **no** (pool reconnect + retry on `OperationalError`).
- Estimated recovery window after worker kill: **65762 ms** (no incident ingest acknowledged loss in steady+recovery error budgets).
- CI fails steady state when error rate > 1%.
