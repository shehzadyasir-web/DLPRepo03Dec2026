"""User behavior analytics: per-user baselines and anomaly scoring (Phase 2)."""
from __future__ import annotations

import datetime as dt
import statistics
from collections import defaultdict
from typing import Any

from .db.database import Database
from .idfile import groups_for

BASELINE_DAYS = 30
COLD_START_MIN_DAYS = 3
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


def _rollup(rows: list[dict]) -> dict[str, dict[str, Any]]:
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
            "observed_days": len(v["days"]),
        }
    return out


def user_baselines(db: Database, allowed: list[str] | None = None, days: int = BASELINE_DAYS) -> dict[str, dict[str, Any]]:
    """Rolling baselines: daily volume, business-hour share, known destinations."""
    start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    wh, args = _channel_where(allowed)
    rows = db.execute(
        f"SELECT user_id, destination, event_ts FROM incidents WHERE user_id IS NOT NULL AND created_at >= ?{wh}",
        [start] + args,
    )
    from .ueba_activity import rows_for_baselines

    since_day = start[:10]
    for r in rows_for_baselines(db, since_day):
        day = str(r["day"])
        cnt = max(1, int(r.get("events") or 1))
        for _ in range(min(cnt, 3)):
            rows.append({"user_id": r["user_id"], "destination": "", "event_ts": f"{day}T12:00:00+00:00"})
    return _rollup(rows)


def peer_group(directory: dict[str, dict], user: str) -> str:
    groups = groups_for(directory, user)
    return groups[0] if groups else "__org"


def peer_group_baselines(
    db: Database, directory: dict[str, dict], allowed: list[str] | None = None, days: int = BASELINE_DAYS,
) -> dict[str, dict[str, Any]]:
    """Aggregate user baselines by primary directory group (peer cohort)."""
    user_bl = user_baselines(db, allowed, days)
    cohort: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for user, b in user_bl.items():
        cohort[peer_group(directory, user)].append(b)
    out: dict[str, dict[str, Any]] = {}
    for grp, vals in cohort.items():
        if not vals:
            continue
        avg_daily = statistics.mean(v["avg_daily_incidents"] for v in vals)
        off = statistics.mean(v["off_hour_ratio"] for v in vals)
        dests: set[str] = set()
        for v in vals:
            dests |= v["destinations"]
        out[grp] = {"avg_daily_incidents": avg_daily, "destinations": dests, "off_hour_ratio": off, "members": len(vals)}
    return out


def org_baseline(user_bl: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if not user_bl:
        return {"avg_daily_incidents": 0.5, "destinations": set(), "off_hour_ratio": 0.05, "observed_days": 0}
    return {
        "avg_daily_incidents": statistics.mean(v["avg_daily_incidents"] for v in user_bl.values()),
        "destinations": set().union(*(v["destinations"] for v in user_bl.values())),
        "off_hour_ratio": statistics.mean(v["off_hour_ratio"] for v in user_bl.values()),
        "observed_days": max(v.get("observed_days", 0) for v in user_bl.values()),
    }


def resolve_baseline(
    user: str,
    user_bl: dict[str, dict[str, Any]],
    peer_bl: dict[str, dict[str, Any]],
    org: dict[str, Any],
    directory: dict[str, dict],
) -> tuple[dict[str, Any], str]:
    """Pick user baseline, else peer group, else org median (cold start)."""
    if user in user_bl and user_bl[user].get("observed_days", 0) >= COLD_START_MIN_DAYS:
        return user_bl[user], "user"
    grp = peer_group(directory, user)
    if grp in peer_bl:
        return peer_bl[grp], "peer_group"
    return org, "org"


def user_anomaly_factors(
    db: Database, user: str, allowed: list[str] | None = None, baselines: dict[str, dict] | None = None,
) -> dict[str, float]:
    """Anomaly multipliers for volume spike, off-hours activity, and new destinations (last 24h)."""
    baselines = baselines or user_baselines(db, allowed)
    base = baselines.get(user, {"avg_daily_incidents": 0.5, "destinations": set(), "off_hour_ratio": 0.05})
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
    off_hours = min(3.0, (off / max(recent, 1)) / max(float(base["off_hour_ratio"]), 0.05))
    new_dest = min(3.0, new_dests * 0.8 + (1 if new_dests else 0))
    return {"volume": round(volume, 2), "off_hours": round(off_hours, 2), "new_destinations": round(new_dest, 2)}


def user_profile(
    db: Database,
    user: str,
    directory: dict[str, dict],
    allowed: list[str] | None = None,
) -> dict[str, Any]:
    user_bl = user_baselines(db, allowed)
    peer_bl = peer_group_baselines(db, directory, allowed)
    org = org_baseline(user_bl)
    base, source = resolve_baseline(user, user_bl, peer_bl, org, directory)
    factors = user_anomaly_factors(db, user, allowed, {user: base})
    uplift = round((factors["volume"] + factors["off_hours"] + factors["new_destinations"]) / 3.0 * 25.0, 2)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).isoformat(timespec="seconds")
    wh, args = _channel_where(allowed)
    rows = db.execute(
        f"SELECT destination, event_ts FROM incidents WHERE user_id = ? AND created_at >= ?{wh}",
        [user, since] + args,
    )
    recent = len(rows)
    off = sum(1 for r in rows if _parse_hour(r["event_ts"]) in OFF_HOURS)
    new_dests = sum(1 for r in rows if r.get("destination") and r["destination"] not in base["destinations"])
    sparkline: list[dict[str, int | str]] = []
    for offset in range(13, -1, -1):
        day = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=offset)).date().isoformat()
        day_col = "(event_ts AT TIME ZONE 'UTC')::date" if db.dialect == "postgresql" else "substr(event_ts,1,10)"
        cnt = db.execute(
            f"SELECT COUNT(*) AS n FROM incidents WHERE user_id = ? AND {day_col} = ?{wh}",
            [user, day] + args,
        )
        sparkline.append({"day": day, "count": int(cnt[0]["n"]) if cnt else 0})
    return {
        "user": user,
        "peer_group": peer_group(directory, user),
        "baseline_source": source,
        "baseline": {
            "avg_daily_incidents": round(float(base["avg_daily_incidents"]), 3),
            "off_hour_ratio": round(float(base["off_hour_ratio"]), 3),
            "known_destinations": len(base["destinations"]),
            "observed_days": int(base.get("observed_days", 0)),
        },
        "current": {
            "incidents_24h": recent,
            "off_hour_ratio": round(off / max(recent, 1), 3),
            "new_destinations": new_dests,
        },
        "factors": factors,
        "risk_uplift": min(100.0, uplift),
        "anomaly_score": min(100.0, uplift),
        "cold_start": source != "user",
        "sparkline": sparkline,
    }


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


def monitored_identities(
    db: Database,
    directory: dict[str, dict],
    allowed: list[str] | None = None,
    *,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """End users seen in incidents (not console accounts) with incident volume and UEBA score."""
    wh, args = _channel_where(allowed)
    rows = db.execute(
        f"SELECT user_id, COUNT(*) AS incidents, MAX(event_ts) AS last_event "
        f"FROM incidents WHERE user_id IS NOT NULL AND length(trim(user_id)) > 0{wh} "
        f"GROUP BY user_id ORDER BY incidents DESC LIMIT ?",
        args + [limit],
    )
    user_bl = user_baselines(db, allowed)
    out: list[dict[str, Any]] = []
    for r in rows:
        user = r["user_id"]
        f = user_anomaly_factors(db, user, allowed, user_bl)
        score = min(100.0, round((f["volume"] + f["off_hours"] + f["new_destinations"]) / 3.0 * 25.0, 1))
        bl = user_bl.get(user, {})
        out.append({
            "user": user,
            "incidents": int(r["incidents"]),
            "last_event": r.get("last_event"),
            "groups": groups_for(directory, user),
            "peer_group": peer_group(directory, user),
            "anomaly_score": score,
            "cold_start": bl.get("observed_days", 0) < COLD_START_MIN_DAYS,
            "observed_days": int(bl.get("observed_days", 0)),
        })
    return out