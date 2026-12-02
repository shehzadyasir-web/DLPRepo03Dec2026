#!/usr/bin/env python3
"""Load N synthetic incidents into PostgreSQL and time the dashboard query paths.

    python3 scripts/benchmark_pg.py postgresql://dlp:...@127.0.0.1:55432/dlp_bench 1000000

Rows are generated server-side with generate_series (fast). Evidence columns
hold a placeholder string, not real ciphertext - this measures query/index
behaviour only. Writes docs/benchmark-postgres.md.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dlp.db import Database  # noqa: E402
from dlp.store import Store  # noqa: E402
from dlp.reports import Reports, ReportParams  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402

FILL = """
INSERT INTO incidents (dedup_key, created_at, event_ts, channel, source, event_type, severity, user_id, destination,
  desired_action, effective_action, mode, simulated, visibility, rules, summary, notes, evidence_enc, policy_version,
  status, assignee, retention_until, updated_at, resolved_at)
SELECT md5('bench' || g), ts, ts, ch, 'bench', 'synthetic', sev,
  'user' || (g % 5000) || '@acme.example', 'dest' || (g % 900) || '.example',
  'block', 'alert', 'monitor', true, 'content',
  jsonb_build_array(jsonb_build_object('id', 'R-' || lpad((g % 13)::text, 3, '0'), 'severity', sev)),
  '{"findings": []}'::jsonb, '[]'::jsonb, 'placeholder', 1,
  (ARRAY['open','open','open','in_progress','resolved','false_positive'])[1 + g % 6],
  CASE WHEN g % 4 = 0 THEN 'analyst' || (g % 20) END, ts + interval '365 days', ts,
  CASE WHEN g % 6 >= 4 THEN ts + ((g % 72) || ' hours')::interval END
FROM (SELECT g, now() - ((g * 31) || ' seconds')::interval AS ts,   -- ~1 year of data
             (ARRAY['network','email','endpoint','cloud'])[1 + g % 4] AS ch,
             (ARRAY['low','medium','medium','high','critical'])[1 + g % 5] AS sev
      FROM generate_series(1, ?) g) s
"""


def timed(fn, n=5):
    best = 1e9
    for _ in range(n):
        t = time.perf_counter()
        out = fn()
        best = min(best, time.perf_counter() - t)
    return best * 1000, out


def main(url: str, n: int) -> None:
    db = Database(url)
    db.reset()
    store = Store(db, Fernet.generate_key())
    t = time.perf_counter()
    db.execute(FILL, (n,))
    db.execute("ANALYZE incidents")
    load_s = time.perf_counter() - t
    size = db.execute("SELECT pg_size_pretty(pg_total_relation_size('incidents')) AS s")[0]["s"]

    first_page = store.list_incidents(limit=50)
    deep_cursor = store.list_incidents(limit=50, before_seq=n // 2)["next_cursor"]
    cases = {
        "latest 50 (no filter)": lambda: store.list_incidents(limit=50),
        "email + critical + open": lambda: store.list_incidents(["email"], "critical", "open", limit=50),
        "keyset page at row ~n/2": lambda: store.list_incidents(limit=50, before_seq=deep_cursor),
        "assignee queue": lambda: store.list_incidents(assignee="analyst4", limit=50),
        "search by user": lambda: store.list_incidents(q="user4242@", limit=50),
        "dashboard stats (group by)": lambda: store.stats(),
        "single incident by id": lambda: store.get(first_page["items"][0]["id"]),
        "REPORT summary, last 30 days (all sections)": lambda: Reports(store).summary(ReportParams.build(None, None, None, None)),
        "REPORT summary, last 365 days (all sections)": lambda: Reports(store).summary(
            ReportParams.build((__import__("datetime").date.today() - __import__("datetime").timedelta(days=364)).isoformat(), None, None, None)),
        "REPORT summary, 30 days, email only": lambda: Reports(store).summary(ReportParams.build(None, None, ["email"], None)),
    }
    rows = []
    for name, fn in cases.items():
        ms, _ = timed(fn, 3 if name.startswith('REPORT') else 5)
        rows.append((name, ms))
    plan = db.execute("EXPLAIN SELECT seq FROM incidents WHERE channel = 'email' AND severity = 'critical' "
                      "AND status = 'open' ORDER BY seq DESC LIMIT 51")
    plan_txt = "\n".join(r["QUERY PLAN"] for r in plan)
    gin = db.execute("""EXPLAIN SELECT seq FROM incidents WHERE rules @> '[{"id": "R-005"}]' LIMIT 50""")
    gin_txt = "\n".join(r["QUERY PLAN"] for r in gin)

    md = [f"# PostgreSQL benchmark ({n:,} synthetic incidents)", "",
          f"- Server: {db.execute('SHOW server_version')[0]['server_version']}, driver: {db.driver}",
          f"- Load time (server-side generate_series): {load_s:.1f} s; table + indexes: {size}",
          "- Timings are best of 5 runs (3 for full reports), measured end-to-end through `Store` (includes driver + JSON decode).", "",
          "| Query (dashboard path) | ms |", "|---|---:|"]
    md += [f"| {name} | {ms:.1f} |" for name, ms in rows]
    md += ["", "Filtered list plan (composite index, no sort, no OFFSET):", "```", plan_txt, "```",
           "", "Rule containment query plan (JSONB GIN):", "```", gin_txt, "```"]
    r365 = Reports(store).summary(ReportParams.build(
        (__import__("datetime").date.today() - __import__("datetime").timedelta(days=364)).isoformat(), None, None, None))
    md += ["", f"365-day report sanity: {r365['totals']['incidents']:,} incidents counted, "
               f"{len(r365['trend'])} days, median hours to close {r365['quality']['median_hours_to_close']}."]
    out = ROOT / "docs" / "benchmark-postgres.md"
    out.write_text("\n".join(md) + "\n")
    print("\n".join(md))
    db.reset()


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1_000_000)
