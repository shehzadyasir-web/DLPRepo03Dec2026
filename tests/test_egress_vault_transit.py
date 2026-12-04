"""Vault Transit KEK adapter for egress keyring."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dlp.egress_keyring import DataKey, KeyRing
from dlp.egress_vault_transit import VaultTransitKEK, parse_transit_spec


def test_parse_transit_spec():
    base, key = parse_transit_spec("vault-transit:https://vault.example:8200/v1/transit#egress-dek")
    assert base == "https://vault.example:8200/v1/transit"
    assert key == "egress-dek"


@pytest.fixture
def vault_transit_mock(monkeypatch):
    store = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _read(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n).decode()) if n else {}

        def _json(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            body = self._read()
            if self.path.endswith("/encrypt/egress-dek"):
                pt = body.get("plaintext")
                store[pt] = "vault:v1:" + pt[:8]
                return self._json(200, {"data": {"ciphertext": store[pt]}})
            if self.path.endswith("/decrypt/egress-dek"):
                ct = body.get("ciphertext")
                for pt, ciph in store.items():
                    if ciph == ct:
                        return self._json(200, {"data": {"plaintext": pt}})
            self._json(400, {"errors": []})

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/transit"
    spec = f"vault-transit:{base}#egress-dek"
    monkeypatch.setenv("VAULT_TOKEN", "s.test")
    monkeypatch.setenv("DLP_EGRESS_KEK_FROM", spec)
    monkeypatch.delenv("DLP_EGRESS_MASTER_KEY", raising=False)
    yield spec
    srv.shutdown()


def test_keyring_wrap_unwrap_via_transit(vault_transit_mock, tmp_path, monkeypatch):
    kr_path = tmp_path / "ring.json"
    monkeypatch.setenv("DLP_EGRESS_KEYRING_FILE", str(kr_path))
    ring = KeyRing(kr_path)
    dk = ring.rotate(DataKey.generate("kid-1"))
    assert dk.key_id == "kid-1"
    data = ring.load()
    wrapped = data["keys"]["kid-1"]["wrapped"]
    assert wrapped.startswith("vault:")
    material = ring.resolve("kid-1")
    assert len(material) == 32

    vt = VaultTransitKEK(vault_transit_mock)
    blob = vt.wrap(b"hello-bytes", key_id="kid-1")
    assert blob.startswith("vault:v1:")
    assert vt.unwrap(blob) == b"hello-bytes"