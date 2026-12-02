"""Signed agent updates with staged rollout (pilot -> broad) and rollback.

A release is the set of Windows agent binaries (x86, x64 and optionally arm64) plus a manifest signed with the agent signing key:

    DLPU1.<base64url(json)>.<base64url(ed25519 signature)>
    {"v":1, "serial": <int, strictly increasing>, "version": "1.4.0", "ring": "pilot"|"broad",
     "rollback": false, "files": {"x86": {"sha256": "...", "size": n}, "x64": {...}}, "issued": "..."}

* The agent accepts a manifest only if the signature verifies and the serial is higher than the last one it
  applied (anti-replay / anti-downgrade). A rollback is therefore an explicit, signed act: re-publish an older
  build under a new serial (``rollback: true``).
* Rings: an agent in ring "pilot" receives the newest release; every other agent receives the newest release
  promoted to "broad". Promotion re-signs the same serial for the broad ring.
* The agent keeps the previous binary and rolls itself back if the new one does not reach a healthy heartbeat
  within three service starts (agent/update.go).
* Binaries are stored under <data>/releases/<serial>/ and served only to authenticated devices.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

from .store import _j, utcnow

UPDATE_PREFIX = "DLPU1"
ARCHES = ("x86", "x64", "arm64")
# optional extra components shipped in the same signed release (native C++ clipboard / RDP channel)
COMPONENTS = ("clipguard-x86", "clipguard-x64")
FILE_KEYS = ARCHES + COMPONENTS
RINGS = ("pilot", "broad")


def release_filename(key: str) -> str:
    return f"dlp-{key}.exe" if key in COMPONENTS else f"dlp-agent-{key}.exe"
_VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][0-9A-Za-z.]{1,20})?$")


class ReleaseError(ValueError):
    pass


class ReleaseMixin:
    """Mixed into AgentService (needs self.db, self.store, self.key, self._data_dir)."""

    def _release_dir(self, serial: int) -> Path:
        return Path(self._data_dir) / "releases" / str(int(serial))

    def _sign_release(self, row: dict, ring: str) -> str:
        from .agents import b64u
        files = row["files"] if isinstance(row["files"], dict) else json.loads(row["files"])
        payload = {"v": 1, "serial": int(row["serial"]), "version": row["version"], "ring": ring,
                   "rollback": bool(row["rollback"]), "files": files, "issued": utcnow()}
        p = b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        return f"{UPDATE_PREFIX}.{p}.{b64u(self.key.sign(f'{UPDATE_PREFIX}.{p}'.encode()))}"

    def _next_release_serial(self) -> int:
        r = self.db.execute("SELECT MAX(serial) AS m FROM agent_releases")
        return int((r[0]["m"] if r else None) or 0) + 1

    def publish_release(self, version: str, binaries: dict[str, bytes], actor: str, notes: str = "",
                        ring: str = "pilot", rollback_of: int | None = None) -> dict:
        if not _VERSION.match(version or ""):
            raise ReleaseError("version must look like 1.4.0")
        if ring not in RINGS:
            raise ReleaseError("ring must be pilot or broad")
        if set(binaries) - set(FILE_KEYS) or not set(binaries) & set(ARCHES):
            raise ReleaseError("give the x86 and/or x64 agent binary (optionally clipguard-x86 / clipguard-x64)")
        for arch, data in binaries.items():
            if not data.startswith(b"MZ") and not data.startswith(b"\x7fELF"):
                raise ReleaseError(f"{arch}: not an executable")
        for c in set(binaries) & set(COMPONENTS):
            users = {"x86": ("x86",), "x64": ("x64", "arm64")}[c.split("-", 1)[1]]   # arm64 agents use the x64 build
            if not set(users) & set(binaries):
                raise ReleaseError(f"{c} given without a matching agent binary")
        serial = self._next_release_serial()
        d = self._release_dir(serial)
        d.mkdir(parents=True, exist_ok=False)
        files = {}
        for arch, data in binaries.items():
            (d / release_filename(arch)).write_bytes(data)
            files[arch] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        row = {"serial": serial, "version": version, "rollback": rollback_of is not None, "files": files}
        manifest = self._sign_release(row, ring)
        self.db.execute("INSERT INTO agent_releases(serial, version, ring, files, manifest, rollback, rollback_of, "
                        "notes, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (serial, version, ring, json.dumps(files), manifest, bool(rollback_of is not None),
                         rollback_of, notes[:500], actor, utcnow()))
        self.store.audit(actor, "agent.release" if rollback_of is None else "agent.release_rollback", str(serial),
                         version=version, ring=ring, rollback_of=rollback_of,
                         sha256={a: f["sha256"] for a, f in files.items()})
        return self.get_release(serial)

    def get_release(self, serial: int) -> dict:
        r = self.db.execute("SELECT * FROM agent_releases WHERE serial = ?", (int(serial),))
        if not r:
            raise ReleaseError("unknown release")
        x = dict(r[0])
        x["files"] = _j(x["files"]) if isinstance(x["files"], str) else x["files"]
        x["rollback"] = bool(x["rollback"])
        x.pop("manifest", None)
        return x

    def list_releases(self) -> list[dict]:
        rows = self.db.execute("SELECT serial FROM agent_releases ORDER BY serial DESC LIMIT 50")
        out = []
        counts = {}
        for a in self.db.execute("SELECT update_serial, update_status FROM agents WHERE status <> 'retired'"):
            k = (a.get("update_serial"), a.get("update_status"))
            counts[k] = counts.get(k, 0) + 1
        for r in rows:
            x = self.get_release(r["serial"])
            x["agents"] = {st: n for (s, st), n in counts.items() if s == x["serial"] and st}
            out.append(x)
        return out

    def promote_release(self, serial: int, actor: str) -> dict:
        rel = self.db.execute("SELECT * FROM agent_releases WHERE serial = ?", (int(serial),))
        if not rel:
            raise ReleaseError("unknown release")
        rel = dict(rel[0])
        if rel["ring"] == "broad":
            raise ReleaseError("already in the broad ring")
        if rel["created_by"] == actor:
            raise ReleaseError("two-person rule: the publisher of a release cannot promote it to the broad ring")
        failed = self.db.execute("SELECT COUNT(*) AS n FROM agents WHERE update_serial = ? AND update_status = "
                                 "'rolled_back'", (int(serial),))[0]["n"]
        if failed:
            raise ReleaseError(f"{failed} pilot agent(s) rolled this release back - investigate before promoting")
        self.db.execute("UPDATE agent_releases SET ring = 'broad', manifest = ?, promoted_by = ?, promoted_at = ? "
                        "WHERE serial = ?", (self._sign_release(rel, "broad"), actor, utcnow(), int(serial)))
        self.store.audit(actor, "agent.release_promote", str(serial), version=rel["version"])
        return self.get_release(serial)

    def rollback_release(self, to_serial: int, actor: str, ring: str = "broad", notes: str = "") -> dict:
        """Re-publish an older build under a new serial, so agents accept it as a newer, signed instruction."""
        old = self.get_release(to_serial)
        d = self._release_dir(to_serial)
        bins = {a: (d / release_filename(a)).read_bytes() for a in old["files"]}
        return self.publish_release(old["version"], bins, actor, notes or f"rollback to release {to_serial}",
                                    ring=ring, rollback_of=int(to_serial))

    # ------------------------------------------------------------------ agent side
    def update_for(self, agent: dict) -> dict | None:
        ring = agent.get("update_ring") or "broad"
        q = "SELECT serial, manifest FROM agent_releases " + ("" if ring == "pilot" else "WHERE ring = 'broad' ") + \
            "ORDER BY serial DESC LIMIT 1"
        r = self.db.execute(q)
        if not r:
            return None
        return {"serial": int(r[0]["serial"]), "manifest": r[0]["manifest"]}

    def release_binary(self, serial: int, arch: str, agent: dict) -> Path:
        if arch not in FILE_KEYS:
            raise ReleaseError("unknown arch")
        offered = self.update_for(agent)
        if not offered or offered["serial"] != int(serial):
            raise ReleaseError("release not offered to this device")
        p = self._release_dir(serial) / release_filename(arch)
        if not p.exists():
            raise ReleaseError("binary not in this release")
        return p

    def record_update_status(self, aid: str, upd: dict) -> None:
        status = str(upd.get("status", ""))
        if status not in ("downloaded", "applied", "healthy", "rolled_back", "failed"):
            return
        serial = int(upd.get("serial") or 0)
        self.db.execute("UPDATE agents SET update_serial = ?, update_status = ?, update_detail = ? WHERE agent_id = ?",
                        (serial, status, str(upd.get("detail", ""))[:300], aid))
        if status in ("rolled_back", "failed", "healthy"):
            self.store.audit(f"agent:{aid}", f"agent.update_{status}", aid, serial=serial,
                             detail=str(upd.get("detail", ""))[:300])

    def set_ring(self, aid: str, ring: str, actor: str) -> None:
        if ring not in RINGS:
            raise ReleaseError("ring must be pilot or broad")
        self.db.execute("UPDATE agents SET update_ring = ? WHERE agent_id = ?", (ring, aid))
        self.store.audit(actor, "agent.ring", aid, ring=ring)

    def delete_release_files(self, serial: int) -> None:     # retention helper (not exposed)
        shutil.rmtree(self._release_dir(serial), ignore_errors=True)
