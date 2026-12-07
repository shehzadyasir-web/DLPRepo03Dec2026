"""UEBA warm-up rows that are not purge-eligible incidents (PCI 10.5.1 friendly)."""
from __future__ import annotations

import datetime as dt
from typing import Any

from .store import utcnow


def ensure_table(db: Any) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS ueba_daily_activity ("
        "user_id TEXT NOT NULL, day TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 1, "
        "source TEXT NOT NULL DEFAULT 'demo', PRIMARY KEY (user_id, day))"
    )


def upsert_day(db: Any, user_id: str, day: str, *, events: int = 1, source: str = "demo") -> None:
    ensure_table(db)
    db.execute(
        "INSERT INTO ueba_daily_activity(user_id, day, events, source) VALUES (?,?,?,?) "
        "ON CONFLICT(user_id, day) DO UPDATE SET events = excluded.events",
        (user_id, day[:10], max(1, int(events)), source[:80]),
    )


def seed_user_days(db: Any, user_id: str, days_ago_range: range) -> int:
    """Insert one row per distinct calendar day (last N days)."""
    base = dt.datetime.now(dt.timezone.utc)
    n = 0
    for off in days_ago_range:
        day = (base - dt.timedelta(days=off)).date().isoformat()
        upsert_day(db, user_id, day, source="demo-frank-ueba")
        n += 1
    return n


def rows_for_baselines(db: Any, since_iso: str) -> list[dict]:
    ensure_table(db)
    return db.execute(
        "SELECT user_id, day, events FROM ueba_daily_activity WHERE day >= substr(?,1,10)",
        (since_iso,),
    )