"""Per-tenant data encryption keys (DEK) wrapped by a master key (KEK) for egress DLPE2 containers.

Local KEK: ``DLP_EGRESS_MASTER_KEY`` (or ``master`` in ``DLP_EGRESS_KEYRING_FILE``).
Vault Transit: ``DLP_EGRESS_KEK_FROM=vault-transit:https://vault:8200/v1/transit#egress-dek`` with
``VAULT_TOKEN`` — wrap/unwrap uses Transit encrypt/decrypt by key name.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEK_SIZE = 32
WRAP_VERSION = 1


def _master_bytes() -> bytes:
    raw = (os.environ.get("DLP_EGRESS_MASTER_KEY") or "").strip()
    if not raw:
        path = (os.environ.get("DLP_EGRESS_KEYRING_FILE") or "").strip()
        if path and Path(path).is_file():
            blob = json.loads(Path(path).read_text())
            raw = str(blob.get("master") or "").strip()
    if not raw:
        raise ValueError("DLP_EGRESS_MASTER_KEY or keyring file master required")
    if raw.startswith("base64:"):
        return base64.b64decode(raw[7:])
    if len(raw) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw):
        return bytes.fromhex(raw)
    return hashlib.sha256(raw.encode()).digest()


@dataclass
class DataKey:
    key_id: str
    material: bytes

    @classmethod
    def generate(cls, key_id: str | None = None) -> "DataKey":
        kid = key_id or secrets.token_hex(8)
        return cls(kid, secrets.token_bytes(DEK_SIZE))


class KeyRing:
    """File-backed key ring: {version, keys: {id: {wrapped, created_at, retired}}}"""

    def __init__(self, path: Path | None = None):
        self.path = path or Path(os.environ.get("DLP_EGRESS_KEYRING_FILE", "data/egress_keyring.json"))

    def _transit(self):
        from .egress_vault_transit import load_transit_kek

        return load_transit_kek()

    def _wrap(self, dek: bytes, key_id: str = "") -> str:
        vt = self._transit()
        if vt is not None:
            return "vault:" + vt.wrap(dek, key_id=key_id)
        kek = _master_bytes()
        nonce = secrets.token_bytes(12)
        ct = AESGCM(kek).encrypt(nonce, dek, b"egress-dek-wrap")
        return base64.b64encode(nonce + ct).decode()

    def _unwrap(self, wrapped: str) -> bytes:
        if wrapped.startswith("vault:"):
            from .egress_vault_transit import load_transit_kek

            vt = load_transit_kek()
            if vt is None:
                raise ValueError("DLP_EGRESS_KEK_FROM required to unwrap vault ciphertext")
            return vt.unwrap(wrapped[6:])
        kek = _master_bytes()
        raw = base64.b64decode(wrapped)
        return AESGCM(kek).decrypt(raw[:12], raw[12:], b"egress-dek-wrap")

    def load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"version": WRAP_VERSION, "keys": {}}
        return json.loads(self.path.read_text())

    def save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2, sort_keys=True))

    def active_key(self) -> DataKey:
        data = self.load()
        keys = data.get("keys") or {}
        active = str(data.get("active_key_id") or "")
        if active and active in keys and not keys[active].get("retired"):
            return DataKey(active, self._unwrap(keys[active]["wrapped"]))
        dk = DataKey.generate()
        self.rotate(dk)
        return dk

    def rotate(self, dk: DataKey | None = None) -> DataKey:
        from .store import utcnow

        dk = dk or DataKey.generate()
        data = self.load()
        keys = data.setdefault("keys", {})
        keys[dk.key_id] = {"wrapped": self._wrap(dk.material, key_id=dk.key_id), "created_at": utcnow(), "retired": False}
        data["active_key_id"] = dk.key_id
        self.save(data)
        return dk

    def resolve(self, key_id: str) -> bytes:
        keys = (self.load().get("keys") or {})
        if key_id not in keys:
            raise KeyError(key_id)
        return self._unwrap(keys[key_id]["wrapped"])