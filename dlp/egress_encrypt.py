"""Encrypt data at egress when policy action is `encrypt` (AES-256-GCM)."""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

META_VERSION = 1
_WRAPPER = b"DLPE1"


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
    key = encryption_key()
    if not key or len(key) not in (16, 24, 32):
        raise ValueError("DLP_EGRESS_ENCRYPT_KEY not configured (32-byte hex, base64:, or passphrase)")
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, data, aad.encode() if aad else None)
    wrapped = _WRAPPER + nonce + ct
    meta = {"alg": "AES-256-GCM", "version": META_VERSION, "bytes_in": len(data), "bytes_out": len(wrapped),
            "key_hint": "DLP_EGRESS_ENCRYPT_KEY"}
    return wrapped, meta


def wrap_for_transfer(filename: str, data: bytes, user: str) -> tuple[bytes, str, dict]:
    out, meta = encrypt_bytes(data, aad=f"{user}:{filename}")
    new_name = (filename or "payload") + ".dlpenc"
    return out, new_name, meta