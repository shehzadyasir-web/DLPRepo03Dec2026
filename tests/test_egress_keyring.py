"""Egress key ring (DLPE2) and rotation."""
from __future__ import annotations

import os

from dlp.egress_encrypt import decrypt_bytes, encrypt_bytes
from dlp.egress_keyring import DataKey, KeyRing


def test_dlpe2_round_trip_with_keyring(tmp_path, monkeypatch):
    master = "base64:" + __import__("base64").b64encode(os.urandom(32)).decode()
    kr_path = tmp_path / "ring.json"
    monkeypatch.setenv("DLP_EGRESS_MASTER_KEY", master)
    monkeypatch.setenv("DLP_EGRESS_KEYRING_FILE", str(kr_path))
    ring = KeyRing(kr_path)
    dk = ring.rotate(DataKey.generate("key-a"))
    monkeypatch.delenv("DLP_EGRESS_ENCRYPT_KEY", raising=False)
    wrapped, meta = encrypt_bytes(b"secret", aad="u@x.example:file.txt")
    assert meta.get("key_id") == "key-a"
    assert wrapped[:5] == b"DLPE2"
    plain = decrypt_bytes(wrapped, aad="u@x.example:file.txt")
    assert plain == b"secret"
    ring.rotate(DataKey.generate("key-b"))
    # old key still decrypts
    plain2 = decrypt_bytes(wrapped, aad="u@x.example:file.txt")
    assert plain2 == b"secret"