"""Rebase synthetic fixture timestamps so charts use the last N days relative to now."""
from __future__ import annotations

import datetime as dt
import json
import re
from typing import Any

from .models import Channel

_ANCHOR = dt.datetime(2026, 11, 20, 9, 0, tzinfo=dt.timezone.utc)
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T")


def _parse_ts(s: str) -> dt.datetime | None:
    if not s or not _ISO_RE.match(s):
        return None
    try:
        if s.endswith("Z"):
            return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _shift_ts(s: str, delta: dt.timedelta) -> str:
    t = _parse_ts(s)
    if not t:
        return s
    out = (t + delta).astimezone(dt.timezone.utc).replace(microsecond=0)
    return out.isoformat().replace("+00:00", "Z")


def _shift_obj(obj: Any, delta: dt.timedelta, keys: tuple[str, ...]) -> Any:
    if isinstance(obj, dict):
        out = dict(obj)
        for k in keys:
            if k in out and isinstance(out[k], str):
                out[k] = _shift_ts(out[k], delta)
        return out
    return obj


def rebase_corpus_item(channel: Channel, raw: Any, *, spread_days: int = 30) -> Any:
    now = dt.datetime.now(dt.timezone.utc)
    target_end = now - dt.timedelta(hours=2)
    target_start = target_end - dt.timedelta(days=spread_days)
    span = (target_end - target_start).total_seconds()
    anchor_span = spread_days * 86400
    delta = (target_start - _ANCHOR)

    if channel == Channel.EMAIL:
        batch = []
        for item in raw:
            env = _shift_obj(item.get("envelope") or {}, delta, ("date", "ts", "received"))
            batch.append({**item, "envelope": env})
        return batch

    if isinstance(raw, str):
        lines = []
        for line in raw.strip().splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            # Preserve relative spacing within corpus by scaling from anchor day
            ts = _parse_ts(str(ev.get("ts") or ev.get("event_ts") or ""))
            if ts:
                rel = (ts - _ANCHOR).total_seconds() / max(anchor_span, 1)
                new_t = target_start + dt.timedelta(seconds=rel * span)
                iso = new_t.replace(microsecond=0).isoformat().replace("+00:00", "Z")
                if "ts" in ev:
                    ev["ts"] = iso
                if "event_ts" in ev:
                    ev["event_ts"] = iso
            lines.append(json.dumps(ev, separators=(",", ":")))
        return "\n".join(lines) + ("\n" if lines else "")
    return raw