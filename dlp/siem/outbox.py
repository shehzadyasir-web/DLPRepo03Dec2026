"""Disk-backed SIEM forward outbox (per destination)."""
from __future__ import annotations

import json
import time
from typing import Any


def enqueue(db, destination_id: str, kind: str, event: dict) -> int:
    now = int(time.time())
    rows = db.execute(
        "INSERT INTO siem_forward_outbox (destination_id, event_kind, event_json, status, attempts, "
        "next_attempt_at, created_at) VALUES (?,?,?,?,0,?,?) RETURNING id",
        (destination_id, kind, json.dumps(event, default=str), "pending", now, now),
    )
    return int(rows[0]["id"]) if rows else 0


def claim_batch(db, destination_id: str, limit: int = 20) -> list[dict]:
    now = int(time.time())
    with db.transaction():
        rows = db.execute(
            "SELECT id, event_kind, event_json, attempts FROM siem_forward_outbox "
            "WHERE destination_id = ? AND status IN ('pending','failed') AND next_attempt_at <= ? "
            "ORDER BY id LIMIT ?",
            (destination_id, now, limit),
        )
        if not rows:
            return []
        ids = [r["id"] for r in rows]
        for rid in ids:
            db.execute("UPDATE siem_forward_outbox SET status = 'sending', attempts = attempts + 1 WHERE id = ?", (rid,))
        out = []
        for row in rows:
            row = dict(row)
            row["event_json"] = json.loads(row["event_json"])
            out.append(row)
        return out


def mark_sent(db, row_ids: list[int]) -> None:
    for rid in row_ids:
        db.execute("UPDATE siem_forward_outbox SET status = 'sent', last_error = NULL WHERE id = ?", (rid,))


def mark_failed(db, row_id: int, attempts: int, error: str, max_attempts: int = 10) -> None:
    delay = min(3600, 5 * (2 ** min(attempts, 6)))
    nxt = int(time.time()) + delay
    status = "dead" if attempts >= max_attempts else "failed"
    db.execute(
        "UPDATE siem_forward_outbox SET status = ?, last_error = ?, next_attempt_at = ? WHERE id = ?",
        (status, error[:500], nxt, row_id),
    )


def depth(db, destination_id: str | None = None) -> int:
    if destination_id:
        rows = db.execute(
            "SELECT COUNT(*) AS n FROM siem_forward_outbox WHERE destination_id = ? "
            "AND status IN ('pending','failed','sending')",
            (destination_id,),
        )
    else:
        rows = db.execute(
            "SELECT COUNT(*) AS n FROM siem_forward_outbox WHERE status IN ('pending','failed','sending')",
        )
    return int(rows[0]["n"]) if rows else 0