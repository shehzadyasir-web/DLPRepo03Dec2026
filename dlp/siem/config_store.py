"""Persist SIEM destination definitions (secrets referenced by env var name only)."""
from __future__ import annotations

import json
import secrets
import uuid
from typing import Any

from ..store import utcnow

ALLOWED_TRANSPORTS = frozenset({
    "syslog_udp", "syslog_tcp", "syslog_tls", "https_webhook", "splunk_hec", "elastic_bulk",
    "azure_log_ingestion", "file",
})
ALLOWED_FORMATS = frozenset({"cef", "leef", "rfc5424_sd", "json", "json_ecs"})


def ensure_tables(db) -> None:
    """Ensure SIEM tables exist (tests may use DB before full schema install)."""
    if db.dialect == "postgresql":
        db.execute(
            "CREATE TABLE IF NOT EXISTS siem_destinations ("
            "id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE, preset TEXT, "
            "config_json TEXT NOT NULL, stats_json TEXT NOT NULL DEFAULT '{}', "
            "created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS siem_forward_outbox ("
            "id BIGSERIAL PRIMARY KEY, destination_id TEXT NOT NULL, event_kind TEXT NOT NULL, "
            "event_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, "
            "next_attempt_at BIGINT NOT NULL, created_at BIGINT NOT NULL, last_error TEXT)"
        )
    else:
        db.execute(
            "CREATE TABLE IF NOT EXISTS siem_destinations ("
            "id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, preset TEXT, "
            "config_json TEXT NOT NULL, stats_json TEXT NOT NULL DEFAULT '{}', "
            "created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS siem_forward_outbox ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, destination_id TEXT NOT NULL, event_kind TEXT NOT NULL, "
            "event_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, "
            "next_attempt_at INTEGER NOT NULL, created_at INTEGER NOT NULL, last_error TEXT)"
        )
    db.execute(
        "CREATE INDEX IF NOT EXISTS ix_siem_outbox_poll ON siem_forward_outbox (destination_id, status, next_attempt_at)"
    )


def validate_config(config: dict) -> dict:
    c = dict(config)
    transport = c.get("transport", "https_webhook")
    if transport not in ALLOWED_TRANSPORTS:
        raise ValueError(f"unsupported transport {transport}")
    fmt = c.get("format", "json_ecs")
    if fmt not in ALLOWED_FORMATS:
        raise ValueError(f"unsupported format {fmt}")
    if transport == "file" and not c.get("file_path"):
        raise ValueError("file_path required for file transport")
    if transport == "azure_log_ingestion":
        if not c.get("azure_dce_url") or not c.get("azure_dcr_rule_id"):
            raise ValueError("azure_dce_url and azure_dcr_rule_id required")
    elif transport not in ("file", "azure_log_ingestion") and not c.get("url"):
        if not transport.startswith("syslog"):
            raise ValueError("url required")
    return c


def list_destinations(db) -> list[dict]:
    rows = db.execute("SELECT * FROM siem_destinations ORDER BY name")
    return [_row_to_api(r) for r in rows]


def get_destination(db, dest_id: str) -> dict | None:
    rows = db.execute("SELECT * FROM siem_destinations WHERE id = ?", (dest_id,))
    return _row_to_api(rows[0]) if rows else None


def upsert_destination(
    db, dest_id: str, name: str, config: dict, *, preset: str | None = None, enabled: bool = True,
) -> dict:
    if get_destination(db, dest_id):
        return update_destination(db, dest_id, name=name, config=config, enabled=enabled)  # type: ignore[return-value]
    cfg = validate_config(config)
    now = utcnow()
    en = bool(enabled) if db.dialect == "postgresql" else int(enabled)
    db.execute(
        "INSERT INTO siem_destinations (id, name, enabled, preset, config_json, stats_json, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (dest_id, name, en, preset, json.dumps(cfg), "{}", now, now),
    )
    return get_destination(db, dest_id)  # type: ignore[return-value]


def create_destination(db, name: str, config: dict, *, preset: str | None = None, enabled: bool = True) -> dict:
    cfg = validate_config(config)
    did = secrets.token_hex(8)
    now = utcnow()
    en = bool(enabled) if db.dialect == "postgresql" else int(enabled)
    db.execute(
        "INSERT INTO siem_destinations (id, name, enabled, preset, config_json, stats_json, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (did, name, en, preset, json.dumps(cfg), "{}", now, now),
    )
    return get_destination(db, did)  # type: ignore[return-value]


def update_destination(db, dest_id: str, *, name: str | None = None, config: dict | None = None,
                       enabled: bool | None = None) -> dict | None:
    row = db.execute("SELECT * FROM siem_destinations WHERE id = ?", (dest_id,))
    if not row:
        return None
    cur = row[0]
    cfg = json.loads(cur["config_json"]) if config is None else validate_config(config)
    nm = name if name is not None else cur["name"]
    if enabled is not None:
        en = bool(enabled) if db.dialect == "postgresql" else int(enabled)
    else:
        en = cur["enabled"] if db.dialect == "postgresql" else int(cur["enabled"])
    now = utcnow()
    db.execute(
        "UPDATE siem_destinations SET name = ?, enabled = ?, config_json = ?, updated_at = ? WHERE id = ?",
        (nm, en, json.dumps(cfg), now, dest_id),
    )
    return get_destination(db, dest_id)


def delete_destination(db, dest_id: str) -> bool:
    return db.execute_rowcount("DELETE FROM siem_destinations WHERE id = ?", (dest_id,)) > 0


def update_stats(db, dest_id: str, stats: dict) -> None:
    db.execute("UPDATE siem_destinations SET stats_json = ? WHERE id = ?", (json.dumps(stats), dest_id))


def _enabled_true_sql(db) -> str:
    return "enabled = TRUE" if db.dialect == "postgresql" else "enabled = 1"


def load_enabled(db) -> list[dict]:
    rows = db.execute(f"SELECT * FROM siem_destinations WHERE {_enabled_true_sql(db)} ORDER BY name")
    out = []
    for r in rows:
        out.append({
            "id": r["id"],
            "name": r["name"],
            "preset": r.get("preset"),
            "config": json.loads(r["config_json"]),
            "stats": json.loads(r.get("stats_json") or "{}"),
        })
    return out


def _row_to_api(row: dict) -> dict:
    cfg = json.loads(row["config_json"])
    safe_cfg = {k: v for k, v in cfg.items() if k not in ("tls_key_file",)}
    return {
        "id": row["id"],
        "name": row["name"],
        "enabled": bool(row["enabled"]),
        "preset": row.get("preset"),
        "config": safe_cfg,
        "stats": json.loads(row.get("stats_json") or "{}"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def upsert_env_destination(db, dest_id: str, name: str, config: dict) -> None:
    cfg = validate_config(config)
    now = utcnow()
    rows = db.execute("SELECT id FROM siem_destinations WHERE id = ?", (dest_id,))
    if rows:
        db.execute(
            "UPDATE siem_destinations SET name = ?, config_json = ?, updated_at = ? WHERE id = ?",
            (name, json.dumps(cfg), now, dest_id),
        )
        return
    en = True if db.dialect == "postgresql" else 1
    db.execute(
        "INSERT INTO siem_destinations (id, name, enabled, preset, config_json, stats_json, created_at, updated_at) "
        "VALUES (?,?,?,'env',?,?,?,?)",
        (dest_id, name, en, json.dumps(cfg), "{}", now, now),
    )