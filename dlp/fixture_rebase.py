"""Rebase synthetic fixture timestamps so charts use the last N days relative to now."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any, Iterator

from .models import Channel

_ANCHOR = dt.datetime(2026, 11, 20, 9, 0, tzinfo=dt.timezone.utc)
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T")
_SPREAD_DAYS_DEFAULT = 30
_RECENCY_BIAS = 0.42  # <1 concentrates more events in recent days


def _parse_ts(s: str) -> dt.datetime | None:
    if not s or not _ISO_RE.match(s):
        return None
    try:
        if s.endswith("Z"):
            return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _event_id(ev: dict, fallback: str) -> str:
    return str(ev.get("id") or ev.get("message_id") or fallback)


def _sort_key(ev: dict, fallback: str) -> tuple:
    ts = _parse_ts(str(ev.get("ts") or ev.get("event_ts") or ""))
    return (ts or _ANCHOR, _event_id(ev, fallback))


def _biased_day_index(i: int, n: int, spread_days: int) -> int:
    """Map ordered index 0..n-1 to day slot 0=oldest in window .. spread_days-1=newest."""
    if n <= 1:
        return spread_days - 1
    u = i / (n - 1)
    biased = u ** _RECENCY_BIAS
    return min(spread_days - 1, int(biased * (spread_days - 1)))


def _planned_time(
    i: int,
    n: int,
    event_key: str,
    *,
    spread_days: int,
    target_end: dt.datetime,
) -> dt.datetime:
    day_idx = _biased_day_index(i, n, spread_days)
    day_date = target_end.date() - dt.timedelta(days=(spread_days - 1 - day_idx))
    digest = hashlib.sha256(event_key.encode()).digest()
    hour = (digest[0] % 20) + 4
    minute = digest[1] % 60
    second = digest[2] % 60
    return dt.datetime.combine(day_date, dt.time(hour, minute, second), tzinfo=dt.timezone.utc)


def _iso_z(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _collect_plans(items: list[tuple[Channel, Any]], *, spread_days: int, target_end: dt.datetime) -> dict[str, str]:
    ordered: list[tuple[str, dict]] = []
    for ch, raw in items:
        if ch == Channel.EMAIL:
            for j, item in enumerate(raw):
                env = item.get("envelope") or {}
                ev = {"id": env.get("message_id"), "ts": env.get("ts")}
                ordered.append((_event_id(ev, f"email-{j}"), ev))
        elif isinstance(raw, str):
            for j, line in enumerate(raw.strip().splitlines()):
                if not line.strip():
                    continue
                ev = json.loads(line)
                ordered.append((_event_id(ev, f"{ch.value}-{j}"), ev))
    ordered.sort(key=lambda pair: _sort_key(pair[1], pair[0]))
    n = len(ordered)
    out: dict[str, str] = {}
    prev: dt.datetime | None = None
    for i, (eid, ev) in enumerate(ordered):
        t = _planned_time(i, n, eid, spread_days=spread_days, target_end=target_end)
        if prev and t <= prev:
            t = prev + dt.timedelta(minutes=4)
        out[eid] = _iso_z(t)
        prev = t
    return out


def _apply_ts(ev: dict, ts: str) -> dict:
    out = dict(ev)
    if "ts" in out or _parse_ts(str(out.get("ts") or "")):
        out["ts"] = ts
    if "event_ts" in out:
        out["event_ts"] = ts
    return out


def rebase_corpus(
    items: list[tuple[Channel, Any]],
    *,
    spread_days: int = _SPREAD_DAYS_DEFAULT,
) -> list[tuple[Channel, Any]]:
    """Rebase all channels together so event times span the last spread_days (biased toward recent)."""
    target_end = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)
    plan = _collect_plans(items, spread_days=spread_days, target_end=target_end)
    out: list[tuple[Channel, Any]] = []
    for ch, raw in items:
        if ch == Channel.EMAIL:
            batch = []
            for j, item in enumerate(raw):
                env = dict(item.get("envelope") or {})
                eid = _event_id({"id": env.get("message_id"), "ts": env.get("ts")}, f"email-{j}")
                if eid in plan:
                    env["ts"] = plan[eid]
                    if "date" in env:
                        env["date"] = plan[eid]
                    if "received" in env:
                        env["received"] = plan[eid]
                batch.append({**item, "envelope": env})
            out.append((ch, batch))
        elif isinstance(raw, str):
            lines = []
            for j, line in enumerate(raw.strip().splitlines()):
                if not line.strip():
                    continue
                ev = json.loads(line)
                eid = _event_id(ev, f"{ch.value}-{j}")
                if eid in plan:
                    ev = _apply_ts(ev, plan[eid])
                lines.append(json.dumps(ev, separators=(",", ":")))
            out.append((ch, "\n".join(lines) + ("\n" if lines else "")))
        else:
            out.append((ch, raw))
    return out


def rebase_corpus_item(channel: Channel, raw: Any, *, spread_days: int = _SPREAD_DAYS_DEFAULT) -> Any:
    """Single-channel rebase (legacy); prefer rebase_corpus for a correlated spread."""
    return rebase_corpus([(channel, raw)], spread_days=spread_days)[0][1]


def align_incident_created_at(store) -> int:
    """After rebased ingest, align created_at with event_ts so UEBA baselines use historical spread."""
    if store.db.dialect == "postgresql":
        rows = store.db.execute(
            "UPDATE incidents SET created_at = event_ts WHERE event_ts IS NOT NULL "
            "AND created_at::date IS DISTINCT FROM event_ts::date RETURNING seq")
    else:
        rows = store.db.execute(
            "UPDATE incidents SET created_at = event_ts WHERE event_ts IS NOT NULL "
            "AND substr(created_at, 1, 10) != substr(event_ts, 1, 10)")
    return len(rows) if rows else 0


def iter_rebased_timestamps(items: list[tuple[Channel, Any]], *, spread_days: int = _SPREAD_DAYS_DEFAULT) -> Iterator[str]:
    """Yield ISO timestamps from a rebased corpus (tests / diagnostics)."""
    for ch, raw in rebase_corpus(items, spread_days=spread_days):
        if ch == Channel.EMAIL:
            for item in raw:
                ts = (item.get("envelope") or {}).get("ts")
                if ts:
                    yield str(ts)
        elif isinstance(raw, str):
            for line in raw.strip().splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                ts = ev.get("ts") or ev.get("event_ts")
                if ts:
                    yield str(ts)