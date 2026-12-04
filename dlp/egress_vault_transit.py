"""Wrap/unwrap egress DEK material via HashiCorp Vault Transit (by key name)."""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15


class VaultTransitError(RuntimeError):
    pass


def _vault_token(env: dict | None = None) -> str:
    e = os.environ if env is None else env
    if e.get("VAULT_TOKEN"):
        return e["VAULT_TOKEN"]
    path = e.get("VAULT_TOKEN_FILE", "")
    if path:
        return open(path, encoding="utf-8").read().strip()
    raise VaultTransitError("vault-transit: set VAULT_TOKEN or VAULT_TOKEN_FILE")


def _http(method: str, url: str, headers: dict, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise VaultTransitError(f"vault HTTP {e.code}") from None
    except OSError as e:
        raise VaultTransitError(str(e)) from None


def parse_transit_spec(spec: str) -> tuple[str, str]:
    """vault-transit:https://vault:8200/v1/transit#egress-dek -> (base, key_name)."""
    rest = spec[len("vault-transit:"):]
    url, _, key = rest.partition("#")
    key = key.strip() or "egress-dek"
    base = url.rstrip("/")
    if not base.endswith("/v1/transit"):
        if "/v1/transit" not in base:
            base = base + "/v1/transit"
    return base, key


class VaultTransitKEK:
    def __init__(self, spec: str, env: dict | None = None):
        self.base, self.key_name = parse_transit_spec(spec)
        self.env = os.environ if env is None else env

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json", "X-Vault-Token": _vault_token(self.env)}
        if self.env.get("VAULT_NAMESPACE"):
            h["X-Vault-Namespace"] = self.env["VAULT_NAMESPACE"]
        return h

    def wrap(self, plaintext: bytes, key_id: str = "") -> str:
        """Return vault ciphertext string (stored in keyring JSON). key_id is recorded in transit context."""
        b64 = base64.b64encode(plaintext).decode()
        ctx = base64.b64encode(json.dumps({"kid": key_id or "default"}).encode()).decode()
        url = f"{self.base}/encrypt/{urllib.parse.quote(self.key_name)}"
        d = _http("POST", url, self._headers(), {"plaintext": b64, "context": ctx})
        ct = (d.get("data") or {}).get("ciphertext")
        if not ct:
            raise VaultTransitError("vault-transit: missing ciphertext")
        return str(ct)

    def unwrap(self, wrapped: str, key_id: str = "") -> bytes:
        url = f"{self.base}/decrypt/{urllib.parse.quote(self.key_name)}"
        d = _http("POST", url, self._headers(), {"ciphertext": wrapped})
        b64 = (d.get("data") or {}).get("plaintext")
        if not b64:
            raise VaultTransitError("vault-transit: missing plaintext")
        return base64.b64decode(b64)


def load_transit_kek(env: dict | None = None) -> VaultTransitKEK | None:
    e = os.environ if env is None else env
    spec = (e.get("DLP_EGRESS_KEK_FROM") or "").strip()
    if spec.startswith("vault-transit:"):
        return VaultTransitKEK(spec, e)
    return None