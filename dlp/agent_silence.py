"""Endpoint agent silence episodes and response workflow (PCI DSS 5.3.5 / 10.7.2)."""
from __future__ import annotations

import datetime as dt
import json
import secrets
from typing import Any

from .store import utcnow

SLA_HOURS = 24
REQUIRED_STEPS = ("acknowledge", "investigate", "resolve")
DISPOSITIONS = frozenset({"acknowledge", "investigate", "resolve", "accept_risk"})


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
    db.execute(
        "CREATE TABLE IF NOT EXISTS agent_silence_episodes ("
        "id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, host TEXT NOT NULL, "
        "opened_at TEXT NOT NULL, closed_at TEXT, silent_since TEXT NOT NULL, "
        "disposition TEXT, owner TEXT, notes TEXT, review_until TEXT, "
        "updated_at TEXT NOT NULL, updated_by TEXT)"
    )
    db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_silence_episode_open ON agent_silence_episodes(agent_id) "
        "WHERE closed_at IS NULL"
    )


def _parse_ts(ts: str | None) -> dt.datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def episode_open(db: Any, agent_id: str) -> dict | None:
    ensure_table(db)
    rows = db.execute(
        "SELECT * FROM agent_silence_episodes WHERE agent_id = ? AND closed_at IS NULL LIMIT 1",
        (agent_id,),
    )
    return _episode_row(rows[0]) if rows else None


def open_episode(db: Any, agent_id: str, host: str, *, silent_since: str, when: str | None = None) -> dict:
    """Start a silence episode if none is open (one episode per continuous silence)."""
    ensure_table(db)
    existing = episode_open(db, agent_id)
    if existing:
        return existing
    when = when or utcnow()
    eid = "ASE-" + secrets.token_hex(6)
    db.execute(
        "INSERT INTO agent_silence_episodes("
        "id, agent_id, host, opened_at, silent_since, updated_at) VALUES (?,?,?,?,?,?)",
        (eid, agent_id, host, when, silent_since, when),
    )
    return episode_open(db, agent_id) or {"id": eid, "agent_id": agent_id, "host": host, "opened_at": when}


def close_episode(db: Any, agent_id: str, *, reason: str, when: str | None = None) -> bool:
    ensure_table(db)
    ep = episode_open(db, agent_id)
    if not ep:
        return False
    when = when or utcnow()
    db.execute(
        "UPDATE agent_silence_episodes SET closed_at = ?, updated_at = ?, notes = COALESCE(notes,'') || ? "
        "WHERE id = ?",
        (when, when, f" [{reason}]", ep["id"]),
    )
    return True


def review_expired(ep: dict) -> bool:
    if ep.get("disposition") != "accept_risk":
        return False
    until = _parse_ts(ep.get("review_until"))
    if until is None:
        return True
    return _now() >= until.astimezone(dt.timezone.utc)


def episode_is_documented(ep: dict | None) -> bool:
    if not ep or ep.get("closed_at"):
        return False
    disp = ep.get("disposition")
    if disp not in DISPOSITIONS:
        return False
    note = (ep.get("notes") or "").strip()
    if len(note) < 10:
        return False
    if disp == "accept_risk":
        if not (ep.get("owner") or "").strip():
            return False
        if review_expired(ep):
            return False
    return True


def episode_blocks_controls(db: Any, agent_id: str) -> bool:
    ep = episode_open(db, agent_id)
    if not ep:
        return False
    if review_expired(ep):
        return False
    return episode_is_documented(ep)


def document_episode(
    db: Any,
    episode_id: str,
    disposition: str,
    actor: str,
    note: str,
    *,
    owner: str | None = None,
    review_until: str | None = None,
    store: Any = None,
) -> dict:
    ensure_table(db)
    if disposition not in DISPOSITIONS:
        raise ValueError(f"disposition must be one of {sorted(DISPOSITIONS)}")
    note = (note or "").strip()
    if len(note) < 10:
        raise ValueError("response notes required (at least 10 characters)")
    if disposition == "accept_risk":
        owner = (owner or "").strip()
        if not owner:
            raise ValueError("owner is required for accepted-risk responses")
        review_until = (review_until or "").strip()
        if not review_until:
            raise ValueError("review_until date is required for accepted-risk")
        ru = _parse_ts(review_until)
        if ru is None or ru <= _now():
            raise ValueError("review_until must be a future ISO date/time")
    rows = db.execute("SELECT * FROM agent_silence_episodes WHERE id = ?", (episode_id,))
    if not rows:
        raise ValueError("no such silence episode")
    ep = _episode_row(rows[0])
    if ep.get("closed_at"):
        raise ValueError("silence episode is already closed")
    now = utcnow()
    db.execute(
        "UPDATE agent_silence_episodes SET disposition = ?, owner = ?, notes = ?, review_until = ?, "
        "updated_at = ?, updated_by = ? WHERE id = ?",
        (disposition, owner, note[:4000], review_until, now, actor, episode_id),
    )
    if store is not None:
        store.close_gap(
            f"agent:{ep['agent_id']}",
            f"Silence episode {episode_id} documented ({disposition})",
            note[:500],
        )
        store.audit(
            actor,
            "agent.silence.respond",
            ep["agent_id"],
            episode_id=episode_id,
            disposition=disposition,
            owner=owner,
            review_until=review_until,
        )
    return episode_open(db, ep["agent_id"]) or get_episode(db, episode_id) or ep


def get_episode(db: Any, episode_id: str) -> dict | None:
    ensure_table(db)
    rows = db.execute("SELECT * FROM agent_silence_episodes WHERE id = ?", (episode_id,))
    return _episode_row(rows[0]) if rows else None


def open_for_agent(db: Any, agent_id: str, host: str, *, when: str | None = None) -> dict:
    """Legacy playbook row (kept for backward compatibility)."""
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
    ep = episode_open(db, agent_id)
    if ep:
        return {"kind": "episode", **ep}
    rows = db.execute(
        "SELECT * FROM agent_silence_responses WHERE agent_id = ? ORDER BY opened_at DESC LIMIT 1",
        (agent_id,),
    )
    return {"kind": "legacy_response", **_row(rows[0])} if rows else None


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
    """True when the current silence episode is documented, or a legacy response fully resolved in SLA."""
    if episode_blocks_controls(db, agent_id):
        return True
    rows = db.execute(
        "SELECT * FROM agent_silence_responses WHERE agent_id = ? ORDER BY opened_at DESC LIMIT 1",
        (agent_id,),
    )
    if not rows:
        return False
    rec = _row(rows[0])
    if not rec.get("resolved_at"):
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
    return n


def _episode_row(r: dict) -> dict:
    return {
        "id": r["id"],
        "agent_id": r["agent_id"],
        "host": r["host"],
        "opened_at": r["opened_at"],
        "closed_at": r.get("closed_at"),
        "silent_since": r["silent_since"],
        "disposition": r.get("disposition"),
        "owner": r.get("owner"),
        "notes": r.get("notes"),
        "review_until": r.get("review_until"),
        "updated_at": r["updated_at"],
        "updated_by": r.get("updated_by"),
    }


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
        "updated_at": r["updated_at"],
    }