"""Encrypt data at egress when policy action is `encrypt` (AES-256-GCM)."""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

META_VERSION = 1
_WRAPPER_V1 = b"DLPE1"
_WRAPPER_V2 = b"DLPE2"


def encryption_key() -> bytes | None:
    raw = os.environ.get("DLP_EGRESS_ENCRYPT_KEY", "").strip()
    if not raw:
        return None
    if raw.startswith("base64:"):
        return base64.b64decode(raw[7:])
    if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw.lower()):
        return bytes.fromhex(raw)
    # Derive 32 bytes from passphrase (document: prefer KMS envelope in production)
    return hashlib.sha256(raw.encode()).digest()


def encrypt_bytes(data: bytes, *, aad: str = "") -> tuple[bytes, dict[str, Any]]:
    key_id = ""
    try:
        from .egress_keyring import KeyRing

        if os.environ.get("DLP_EGRESS_KEYRING_FILE") or os.environ.get("DLP_EGRESS_MASTER_KEY"):
            dk = KeyRing().active_key()
            key, key_id = dk.material, dk.key_id
        else:
            key = encryption_key()
    except (ValueError, KeyError):
        key = encryption_key()
    if not key or len(key) not in (16, 24, 32):
        raise ValueError("DLP_EGRESS_ENCRYPT_KEY or keyring not configured")
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, data, aad.encode() if aad else None)
    body = nonce + ct
    if key_id:
        wrapped = _WRAPPER_V2 + bytes([len(key_id)]) + key_id.encode() + body
        hint = "DLP_EGRESS_KEYRING_FILE"
    else:
        wrapped = _WRAPPER_V1 + body
        hint = "DLP_EGRESS_ENCRYPT_KEY"
    meta = {"alg": "AES-256-GCM", "version": META_VERSION, "bytes_in": len(data), "bytes_out": len(wrapped),
            "key_hint": hint, "key_id": key_id or None}
    return wrapped, meta


def decrypt_bytes(wrapped: bytes, *, aad: str = "") -> bytes:
    if wrapped[:5] == _WRAPPER_V1:
        key = encryption_key()
        if not key:
            raise ValueError("DLP_EGRESS_ENCRYPT_KEY required for DLPE1")
        if len(key) != 32:
            key = hashlib.sha256(key).digest()
        nonce, ct = wrapped[5:17], wrapped[17:]
        return AESGCM(key).decrypt(nonce, ct, aad.encode() if aad else None)
    if wrapped[:5] == _WRAPPER_V2:
        klen = wrapped[5]
        key_id = wrapped[6 : 6 + klen].decode()
        from .egress_keyring import KeyRing

        key = KeyRing().resolve(key_id)
        body = wrapped[6 + klen :]
        nonce, ct = body[:12], body[12:]
        return AESGCM(key).decrypt(nonce, ct, aad.encode() if aad else None)
    raise ValueError("not a DLPE container")


def wrap_for_transfer(filename: str, data: bytes, user: str) -> tuple[bytes, str, dict]:
    out, meta = encrypt_bytes(data, aad=f"{user}:{filename}")
    new_name = (filename or "payload") + ".dlpenc"
    return out, new_name, meta