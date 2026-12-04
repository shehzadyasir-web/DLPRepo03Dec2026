"""Server-issued commands delivered on agent heartbeat (isolate/unisolate)."""
from __future__ import annotations

import json
from typing import Any

from .store import Store, utcnow


class AgentCommandService:
    def __init__(self, store: Store):
        self.store = store

    def ensure_table(self) -> None:
        if self.store.db.dialect == "postgresql":
            return
        self.store.db.execute(
            """CREATE TABLE IF NOT EXISTS agent_commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, kind TEXT NOT NULL,
            payload_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL, created_by TEXT NOT NULL, applied_at TEXT,
            server_allow_hosts TEXT)"""
        )

    def queue(self, agent_id: str, kind: str, actor: str, payload: dict | None = None, *,
              server_hosts: list[str] | None = None) -> dict:
        self.ensure_table()
        hosts = server_hosts or []
        params = (agent_id, kind, json.dumps(payload or {}), "pending", utcnow(), actor, json.dumps(hosts))
        if self.store.db.dialect == "postgresql":
            rid = self.store.db.execute(
                "INSERT INTO agent_commands(agent_id, kind, payload_json, status, created_at, created_by, "
                "server_allow_hosts) VALUES (?,?,?,?,?,?,?) RETURNING id",
                params,
            )[0]["id"]
        else:
            self.store.db.execute(
                "INSERT INTO agent_commands(agent_id, kind, payload_json, status, created_at, created_by, "
                "server_allow_hosts) VALUES (?,?,?,?,?,?,?)",
                params,
            )
            rid = self.store.db.execute("SELECT last_insert_rowid() AS id")[0]["id"]
        self.store.audit(actor, f"agent.command.{kind}", agent_id, command_id=rid, payload=payload or {})
        return {"id": rid, "agent_id": agent_id, "kind": kind, "status": "pending"}

    def pending_for(self, agent_id: str, limit: int = 10) -> list[dict]:
        self.ensure_table()
        rows = self.store.db.execute(
            "SELECT id, kind, payload_json, server_allow_hosts FROM agent_commands "
            "WHERE agent_id = ? AND status = 'pending' ORDER BY id LIMIT ?",
            (agent_id, int(limit)),
        )
        out = []
        for r in rows:
            out.append({
                "id": r["id"],
                "kind": r["kind"],
                "payload": json.loads(r["payload_json"] or "{}"),
                "server_allow_hosts": json.loads(r.get("server_allow_hosts") or "[]"),
            })
        return out

    def acknowledge(self, agent_id: str, command_id: int, status: str, detail: str | None = None) -> None:
        self.ensure_table()
        self.store.db.execute(
            "UPDATE agent_commands SET status = ?, applied_at = ? WHERE id = ? AND agent_id = ?",
            (status, utcnow(), int(command_id), agent_id),
        )
        self.store.audit(f"agent:{agent_id}", "agent.command.ack", str(command_id), status=status, detail=detail)