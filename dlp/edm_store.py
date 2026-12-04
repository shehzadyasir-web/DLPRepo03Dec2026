"""Admin-managed EDM / document fingerprint indexes (hashes only on disk)."""
from __future__ import annotations

import json
import re
import secrets
import uuid
from pathlib import Path

from .detectors import ExactMatchIndex
from .doc_fingerprint import index_from_bytes
from .store import Store, utcnow

_SAFE = re.compile(r"^[a-zA-Z0-9_-]{3,64}$")


class EdmError(ValueError):
    pass


class EdmStore:
    def __init__(self, data_dir: Path, store: Store, policy_dir: Path):
        self.root = Path(data_dir) / "edm"
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.policy_dir = Path(policy_dir)
        self._ensure_table()

    def _ensure_table(self) -> None:
        self.store.db.execute(
            """CREATE TABLE IF NOT EXISTS edm_indexes (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
            object_path TEXT NOT NULL, meta_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL, created_by TEXT NOT NULL)"""
        )

    def list(self) -> list[dict]:
        self._ensure_table()
        rows = self.store.db.execute("SELECT id, name, kind, meta_json, created_at, created_by FROM edm_indexes ORDER BY name")
        out = []
        for r in rows:
            meta = json.loads(r["meta_json"] or "{}")
            out.append({
                "id": r["id"],
                "name": r["name"],
                "kind": r["kind"],
                "created_at": r["created_at"],
                "created_by": r["created_by"],
                **meta,
            })
        return out

    def create_exact(self, name: str, values: list[str], actor: str) -> dict:
        name = (name or "").strip()
        if not _SAFE.match(name):
            raise EdmError("name must be 3-64 alphanumeric, underscore, or hyphen")
        vals = [v.strip() for v in values if v.strip()]
        if len(vals) < 1:
            raise EdmError("at least one value required")
        if len(vals) > 500_000:
            raise EdmError("too many values (max 500000)")
        iid = f"edm-{uuid.uuid4().hex[:12]}"
        salt = secrets.token_hex(16)
        idx = ExactMatchIndex.build(name, salt, vals)
        payload = {"name": name, "salt": salt, "hashes": sorted(idx.hashes)}
        path = self.root / f"{iid}.json"
        path.write_text(json.dumps(payload, separators=(",", ":")))
        meta = {"hash_count": len(idx.hashes), "value_count": len(vals)}
        self._insert(iid, name, "exact", path, meta, actor)
        self.store.audit(actor, "edm.index.create", iid, kind="exact", name=name, hash_count=len(idx.hashes))
        self.materialize_for_policy(self.policy_dir)
        return {"id": iid, "name": name, "kind": "exact", **meta, "policy_identifier": self.policy_identifier_spec(iid)}

    def create_document(self, name: str, data: bytes, actor: str, *, filename: str = "") -> dict:
        name = (name or "").strip()
        if not _SAFE.match(name):
            raise EdmError("name must be 3-64 alphanumeric, underscore, or hyphen")
        if not data or len(data) > 25 * 1024 * 1024:
            raise EdmError("document must be 1 byte – 25 MB")
        iid = f"edf-{uuid.uuid4().hex[:12]}"
        fp = index_from_bytes(data)
        fp["name"] = name
        fp["filename"] = filename[:200]
        path = self.root / f"{iid}.json"
        path.write_text(json.dumps(fp, separators=(",", ":")))
        meta = {"chunk_count": len(fp["chunks"]), "sha256": fp["sha256"], "filename": fp.get("filename")}
        self._insert(iid, name, "document", path, meta, actor)
        self.store.audit(actor, "edm.index.create", iid, kind="document", name=name, chunks=len(fp["chunks"]))
        self.materialize_for_policy(self.policy_dir)
        return {"id": iid, "name": name, "kind": "document", **meta, "policy_identifier": self.policy_identifier_spec(iid)}

    def _insert(self, iid: str, name: str, kind: str, path: Path, meta: dict, actor: str) -> None:
        self.store.db.execute(
            "INSERT INTO edm_indexes(id, name, kind, object_path, meta_json, created_at, created_by) VALUES (?,?,?,?,?,?,?)",
            (iid, name, kind, str(path), json.dumps(meta), utcnow(), actor),
        )

    def load_payload(self, iid: str) -> dict:
        rows = self.store.db.execute("SELECT object_path FROM edm_indexes WHERE id = ?", (iid,))
        if not rows:
            raise EdmError("unknown index")
        return json.loads(Path(rows[0]["object_path"]).read_text())

    def policy_identifier_spec(self, iid: str) -> dict:
        rows = self.store.db.execute("SELECT kind FROM edm_indexes WHERE id = ?", (iid,))
        if not rows:
            raise EdmError("unknown index")
        kind = rows[0]["kind"]
        if kind == "exact":
            return {"exact_match": f"edm/{iid}.json"}
        return {"doc_fingerprint": f"edm/{iid}.json"}

    def materialize_for_policy(self, policy_dir: Path) -> None:
        """Copy all indexes into policies/edm for Identifier.from_dict paths."""
        dest = policy_dir / "edm"
        dest.mkdir(parents=True, exist_ok=True)
        self._ensure_table()
        for r in self.store.db.execute("SELECT id, object_path FROM edm_indexes"):
            src = Path(r["object_path"])
            if src.is_file():
                (dest / f"{r['id']}.json").write_text(src.read_text())

