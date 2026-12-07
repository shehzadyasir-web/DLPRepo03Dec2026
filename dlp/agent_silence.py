"""Endpoint agent silence response workflow (PCI DSS 5.3.5 / 10.7.2)."""
from __future__ import annotations

import datetime as dt
import json
import secrets
from typing import Any

from .store import utcnow

SLA_HOURS = 24
REQUIRED_STEPS = ("acknowledge", "investigate", "resolve")


def ensure_table(db: Any) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS agent_silence_responses ("
        "id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, host TEXT NOT NULL, "
        "opened_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', "
        "steps_json TEXT NOT NULL DEFAULT '[]', ticket_ref TEXT, "
        "resolved_at TEXT, updated_at TEXT NOT NULL)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_agent_silence_open ON agent_silence_responses(agent_id) "
        "WHERE resolved_at IS NULL"
    )


def open_for_agent(db: Any, agent_id: str, host: str, *, when: str | None = None) -> dict:
    ensure_table(db)
    when = when or utcnow()
    rows = db.execute(
        "SELECT id FROM agent_silence_responses WHERE agent_id = ? AND resolved_at IS NULL LIMIT 1",
        (agent_id,),
    )
    if rows:
        return {"id": rows[0]["id"], "created": False}
    rid = "ASR-" + secrets.token_hex(6)
    steps = [{"step": s, "done": False, "at": None, "by": None, "note": None} for s in REQUIRED_STEPS]
    db.execute(
        "INSERT INTO agent_silence_responses(id, agent_id, host, opened_at, status, steps_json, updated_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (rid, agent_id, host, when, "open", json.dumps(steps), when),
    )
    return {"id": rid, "created": True}


def list_open(db: Any) -> list[dict]:
    ensure_table(db)
    rows = db.execute("SELECT * FROM agent_silence_responses WHERE resolved_at IS NULL ORDER BY opened_at")
    return [_row(r) for r in rows or []]


def get(db: Any, response_id: str) -> dict | None:
    ensure_table(db)
    rows = db.execute("SELECT * FROM agent_silence_responses WHERE id = ?", (response_id,))
    return _row(rows[0]) if rows else None


def for_agent(db: Any, agent_id: str) -> dict | None:
    ensure_table(db)
    rows = db.execute(
        "SELECT * FROM agent_silence_responses WHERE agent_id = ? ORDER BY opened_at DESC LIMIT 1",
        (agent_id,),
    )
    return _row(rows[0]) if rows else None


def complete_step(db: Any, response_id: str, step: str, actor: str, note: str) -> dict:
    ensure_table(db)
    if step not in REQUIRED_STEPS:
        raise ValueError(f"step must be one of {REQUIRED_STEPS}")
    note = (note or "").strip()
    if len(note) < 10:
        raise ValueError("describe the response action (at least 10 characters)")
    rows = db.execute("SELECT * FROM agent_silence_responses WHERE id = ?", (response_id,))
    if not rows:
        raise ValueError("no such silence response")
    row = _row(rows[0])
    steps = row["steps"]
    for s in steps:
        if s["step"] == step:
            s.update(done=True, at=utcnow(), by=actor, note=note[:2000])
    status = "resolved" if all(s["done"] for s in steps) else "in_progress"
    resolved_at = utcnow() if status == "resolved" else None
    db.execute(
        "UPDATE agent_silence_responses SET steps_json = ?, status = ?, resolved_at = ?, updated_at = ? WHERE id = ?",
        (json.dumps(steps), status, resolved_at, utcnow(), response_id),
    )
  # resolve matching coverage gap when done
    if resolved_at:
        db.execute(
            "UPDATE coverage_gaps SET resolved_at = ?, cause = ?, remediation = ? "
            "WHERE resolved_at IS NULL AND connector = ?",
            (
                resolved_at,
                f"Agent silence response {response_id} completed",
                note[:500],
                f"agent:{row['agent_id']}",
            ),
        )
    return get(db, response_id) or row


def documented_response_for_stale(db: Any, agent_id: str, *, sla_hours: int = SLA_HOURS) -> bool:
    """True when the latest silence response has all steps done within SLA."""
    rec = for_agent(db, agent_id)
    if not rec or not rec.get("resolved_at"):
        return False
    try:
        opened = dt.datetime.fromisoformat(str(rec["opened_at"]).replace("Z", "+00:00"))
        resolved = dt.datetime.fromisoformat(str(rec["resolved_at"]).replace("Z", "+00:00"))
    except ValueError:
        return False
    if (resolved - opened).total_seconds() > sla_hours * 3600:
        return False
    return all(s.get("done") for s in rec.get("steps") or [])


def sync_stale_agents(agents_svc, store) -> int:
    """Open silence response records (and optional ticket) for each stale active agent."""
    from .agents import STALE_AFTER_SECONDS

    ensure_table(store.db)
    cutoff = (
        dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=STALE_AFTER_SECONDS)
    ).isoformat(timespec="seconds")
    stale_rows = store.db.execute(
        "SELECT agent_id, host, last_seen FROM agents WHERE status='active' AND last_seen < ?",
        (cutoff,),
    )
    n = 0
    for r in stale_rows or []:
        out = open_for_agent(store.db, r["agent_id"], r["host"])
        if out.get("created"):
            store.audit(
                "system",
                "agent.silence.detected",
                r["agent_id"],
                host=r["host"],
                last_seen=r["last_seen"],
                response_id=out["id"],
            )
            n += 1
            if agents_svc and getattr(agents_svc, "store", None):
                try:
                    notify = getattr(getattr(agents_svc, "store", None), "on_audit", None)
                except Exception:  # noqa: BLE001
                    notify = None
                _ = notify
        # ticket via notifier on svc - handled in agents check_stale caller
    return n


def _row(r: dict) -> dict:
    steps = json.loads(r.get("steps_json") or "[]")
    return {
        "id": r["id"],
        "agent_id": r["agent_id"],
        "host": r["host"],
        "opened_at": r["opened_at"],
        "status": r["status"],
        "steps": steps,
        "ticket_ref": r.get("ticket_ref"),
        "resolved_at": r.get("resolved_at"),
        "updated_at": r.get("updated_at"),
    }