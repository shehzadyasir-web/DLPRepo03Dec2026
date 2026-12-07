"""Media sanitisation evidence register (BNM RMiT Appendix 5 B.3)."""
from __future__ import annotations

import datetime as dt
import json
import secrets
from typing import Any

from .store import utcnow

METHODS = ("clear", "purge", "destroy")
MAX_AGE_DAYS = 365


def ensure_table(db: Any) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS media_sanitization_records ("
        "id TEXT PRIMARY KEY, asset_tag TEXT NOT NULL, method TEXT NOT NULL, "
        "sanitized_at TEXT NOT NULL, operator TEXT NOT NULL, verifier TEXT, "
        "certificate_sha256 TEXT, demo INTEGER NOT NULL DEFAULT 0, notes TEXT, "
        "created_at TEXT NOT NULL, created_by TEXT NOT NULL)"
    )


def list_records(db: Any, *, limit: int = 200) -> list[dict]:
    ensure_table(db)
    rows = db.execute(
        "SELECT * FROM media_sanitization_records ORDER BY sanitized_at DESC LIMIT ?",
        (min(limit, 500),),
    )
    return [dict(r) for r in rows or []]


def create_record(
    db: Any,
    *,
    asset_tag: str,
    method: str,
    sanitized_at: str,
    operator: str,
    verifier: str,
    actor: str,
    certificate_sha256: str | None = None,
    demo: bool = False,
    notes: str | None = None,
    store: Any | None = None,
) -> dict:
    ensure_table(db)
    method = method.lower()
    if method not in METHODS:
        raise ValueError(f"method must be one of {METHODS}")
    tag = (asset_tag or "").strip()
    if len(tag) < 2:
        raise ValueError("asset_tag required")
    rid = "MSR-" + secrets.token_hex(5)
    now = utcnow()
    db.execute(
        "INSERT INTO media_sanitization_records("
        "id, asset_tag, method, sanitized_at, operator, verifier, certificate_sha256, "
        "demo, notes, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (
            rid,
            tag[:200],
            method,
            sanitized_at,
            (operator or "").strip()[:200],
            (verifier or "").strip()[:200] or None,
            (certificate_sha256 or "").strip()[:64] or None,
            1 if demo else 0,
            (notes or "").strip()[:2000] or None,
            now,
            actor,
        ),
    )
    rec = get_record(db, rid) or {}
    if store is not None:
        store.audit(actor, "media.sanitization.create", rid, asset_tag=tag, method=method, demo=demo)
    return rec


def update_record(
    db: Any,
    record_id: str,
    *,
    actor: str,
    store: Any | None = None,
    **fields: str,
) -> dict:
    ensure_table(db)
    rec = get_record(db, record_id)
    if not rec:
        raise ValueError("no such record")
    allowed = {"asset_tag", "method", "sanitized_at", "operator", "verifier", "certificate_sha256", "notes"}
    sets, args = [], []
    for k, v in fields.items():
        if k not in allowed or v is None:
            continue
        sets.append(f"{k} = ?")
        args.append(v)
    if not sets:
        return rec
    args.append(record_id)
    db.execute(f"UPDATE media_sanitization_records SET {', '.join(sets)} WHERE id = ?", args)
    out = get_record(db, record_id) or rec
    if store is not None:
        before = {k: rec.get(k) for k in fields if k in allowed}
        after = {k: out.get(k) for k in fields if k in allowed}
        store.audit(actor, "media.sanitization.update", record_id, before=before, after=after)
    return out


def get_record(db: Any, record_id: str) -> dict | None:
    ensure_table(db)
    rows = db.execute("SELECT * FROM media_sanitization_records WHERE id = ?", (record_id,))
    return dict(rows[0]) if rows else None


def register_compliance_status(db: Any, *, at: dt.datetime | None = None) -> tuple[str, str, int]:
    """Return RMiT-style status token, evidence text, count of current entries."""
    ensure_table(db)
    rows = list_records(db, limit=500)
    if not rows:
        return (
            "INFO",
            "No sanitisation records in the register yet. Upload certificates when media is retired.",
            0,
        )
    at = at or dt.datetime.now(dt.timezone.utc)
    cutoff = (at - dt.timedelta(days=MAX_AGE_DAYS)).date().isoformat()
    current = [r for r in rows if str(r.get("sanitized_at") or "")[:10] >= cutoff]
    demo_n = sum(1 for r in current if r.get("demo"))
    if not current:
        return (
            "ACTION",
            f"{len(rows)} historical record(s); none within the last {MAX_AGE_DAYS} days.",
            0,
        )
    sample = ", ".join(f"{r['asset_tag']} ({r['method']})" for r in current[:4])
    demo = f" Includes {demo_n} DEMO-labelled sample(s)." if demo_n else ""
    return (
        "PASS",
        f"{len(current)} current sanitisation record(s) (NIST 800-88): {sample}.{demo}",
        len(current),
    )