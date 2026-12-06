"""Contract tests for console relativeTime pluralisation (mirrors console/src/lib/format.ts)."""
from __future__ import annotations

import datetime as dt

import pytest


def _relative_time(ts: str, *, now: dt.datetime) -> str:
    def plural(n: float, unit: str) -> str:
        v = max(1, round(n))
        suffix = unit if v == 1 else f"{unit}s"
        return f"{v} {suffix} ago"

    t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000
    sec = round((now.timestamp() * 1000 - t) / 1000)
    if sec < 60:
        return plural(max(1, sec), "second")
    if sec < 3600:
        return plural(sec / 60, "minute")
    if sec < 86400:
        return plural(sec / 3600, "hour")
    return plural(sec / 86400, "day")


@pytest.mark.parametrize("sec_ago,expect", [
    (45, "45 seconds ago"),
    (90, "2 minutes ago"),
    (60, "1 minute ago"),
    (3600, "1 hour ago"),
    (86400, "1 day ago"),
])
def test_relative_pluralisation(sec_ago, expect):
    now = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.timezone.utc)
    ts = (now - dt.timedelta(seconds=sec_ago)).isoformat().replace("+00:00", "Z")
    assert _relative_time(ts, now=now) == expect