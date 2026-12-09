# Performance and production readiness

Production serving uses **gunicorn** (`dlp.wsgi:app`) with PostgreSQL. Local development may use `python run.py`.

The **production-readiness** CI job runs `scripts/production_readiness_ci.sh`:

- Gunicorn with multiple workers (not the Flask dev server)
- ~2 minute mixed load (`scripts/mixed_load_benchmark.py`): ingest, incidents list, `dlpd` `/api/enforce/decide`
- Worker kill + short outage/recovery sampling
- Fails when steady-state error rate exceeds **1%**

Measured numbers are written to the section **Measured production readiness (CI)** below by `scripts/write_performance_md.py`.