"""Durable notification outbox (PostgreSQL / SQLite) for SIEM, webhook and e-mail delivery."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any


def enqueue(db, kind: str, payload: Any) -> str:
    delivery_id = secrets.token_hex(16)
    now = int(time.time())
    db.execute(
        "INSERT INTO notify_outbox (delivery_id, kind, payload, status, attempts, next_attempt_at, created_at) "
        "VALUES (?,?,?,?,0,?,?)",
        (delivery_id, kind, json.dumps(payload, default=str), "pending", now, now),
    )
    return delivery_id


def claim_one(db) -> dict | None:
    now = int(time.time())
    with db.transaction():
        rows = db.execute(
            "SELECT id, kind, payload, attempts FROM notify_outbox WHERE status IN ('pending','failed') "
            "AND next_attempt_at <= ? ORDER BY id LIMIT 1",
            (now,),
        )
        if not rows:
            return None
        row = rows[0]
        db.execute("UPDATE notify_outbox SET status = 'sending', attempts = attempts + 1 WHERE id = ?",
                   (row["id"],))
        row["payload"] = json.loads(row["payload"])
        return row


def mark_sent(db, row_id: int) -> None:
    db.execute("UPDATE notify_outbox SET status = 'sent', last_error = NULL WHERE id = ?", (row_id,))


def mark_failed(db, row_id: int, attempts: int, error: str, max_attempts: int = 8) -> None:
    delay = min(3600, 5 * (2 ** min(attempts, 6)))
    nxt = int(time.time()) + delay
    status = "dead" if attempts >= max_attempts else "failed"
    db.execute(
        "UPDATE notify_outbox SET status = ?, last_error = ?, next_attempt_at = ? WHERE id = ?",
        (status, error[:500], nxt, row_id),
    )


def depth(db) -> int:
    rows = db.execute("SELECT COUNT(*) AS n FROM notify_outbox WHERE status IN ('pending','failed','sending')")
    return int(rows[0]["n"]) if rows else 0