"""User behavior analytics: per-user baselines and anomaly scoring (Phase 2)."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Any

from .db.database import Database

BASELINE_DAYS = 30
OFF_HOURS = range(0, 6)  # 00:00-05:59 UTC


def _channel_where(allowed: list[str] | None) -> tuple[str, list]:
    if not allowed:
        return "", []
    return f" AND channel IN ({','.join('?' * len(allowed))})", list(allowed)


def _parse_hour(ts: str) -> int:
    try:
        t = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return t.hour
    except ValueError:
        return 12


def user_baselines(db: Database, allowed: list[str] | None = None, days: int = BASELINE_DAYS) -> dict[str, dict[str, Any]]:
    """Rolling baselines: daily volume, business-hour share, known destinations."""
    start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    wh, args = _channel_where(allowed)
    rows = db.execute(
        f"SELECT user_id, destination, event_ts FROM incidents WHERE user_id IS NOT NULL AND created_at >= ?{wh}",
        [start] + args,
    )
    per: dict[str, dict] = defaultdict(lambda: {"days": defaultdict(int), "dests": set(), "off_hour": 0, "total": 0})
    for r in rows:
        u = r["user_id"]
        day = str(r["event_ts"])[:10]
        per[u]["days"][day] += 1
        per[u]["total"] += 1
        if _parse_hour(r["event_ts"]) in OFF_HOURS:
            per[u]["off_hour"] += 1
        if r.get("destination"):
            per[u]["dests"].add(r["destination"])
    out: dict[str, dict[str, Any]] = {}
    for u, v in per.items():
        n_days = max(len(v["days"]), 1)
        out[u] = {
            "avg_daily_incidents": v["total"] / n_days,
            "destinations": set(v["dests"]),
            "off_hour_ratio": v["off_hour"] / max(v["total"], 1),
        }
    return out


def user_anomaly_factors(
    db: Database, user: str, allowed: list[str] | None = None, baselines: dict[str, dict] | None = None,
) -> dict[str, float]:
    """Anomaly multipliers for volume spike, off-hours activity, and new destinations (last 24h)."""
    baselines = baselines or user_baselines(db, allowed)
    base = baselines.get(user, {"avg_daily_incidents": 0.5, "destinations": set(), "off_hour_ratio": 0.0})
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).isoformat(timespec="seconds")
    wh, args = _channel_where(allowed)
    rows = db.execute(
        f"SELECT destination, event_ts FROM incidents WHERE user_id = ? AND created_at >= ?{wh}",
        [user, since] + args,
    )
    recent = len(rows)
    off = sum(1 for r in rows if _parse_hour(r["event_ts"]) in OFF_HOURS)
    new_dests = sum(1 for r in rows if r.get("destination") and r["destination"] not in base["destinations"])
    avg = max(float(base["avg_daily_incidents"]), 0.1)
    volume = min(3.0, recent / avg)
    off_hours = min(3.0, (off / max(recent, 1)) / max(base["off_hour_ratio"], 0.05))
    new_dest = min(3.0, new_dests * 0.8 + (1 if new_dests else 0))
    return {"volume": round(volume, 2), "off_hours": round(off_hours, 2), "new_destinations": round(new_dest, 2)}


def ueba_component_score(db: Database, allowed: list[str] | None = None) -> float:
    """Organisation-wide UEBA uplift 0-100 from recent user anomalies."""
    bl = user_baselines(db, allowed)
    if not bl:
        return 0.0
    scores: list[float] = []
    for user in bl:
        f = user_anomaly_factors(db, user, allowed, bl)
        uplift = (f["volume"] + f["off_hours"] + f["new_destinations"]) / 3.0
        scores.append(min(100.0, uplift * 25.0))
    if not scores:
        return 0.0
    scores.sort(reverse=True)
    top = scores[: max(1, len(scores) // 5)]  # focus on worst fifth
    return round(sum(top) / len(top), 2)