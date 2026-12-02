"""dlp/keysource.py: evidence keys from Vault, Azure Key Vault and AWS Secrets Manager (local mock servers)."""
from __future__ import annotations

import datetime as dt
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dlp.config import ConfigError, Settings
from dlp.keysource import KeySourceError, load_keys, sigv4_headers

KEYS = "a2V5LW9uZS1zeW50aGV0aWMtMDAwMDAwMDAwMDAwMDA=,a2V5LXR3by1zeW50aGV0aWMtMDAwMDAwMDAwMDAwMDA="


@pytest.fixture
def mock():
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            seen.append(("GET", self.path, dict(self.headers)))
            if self.path.startswith("/v1/secret/data/dlp"):
                if self.headers.get("X-Vault-Token") != "s.synthetic":
                    return self._send(403, {"errors": ["permission denied"]})
                return self._send(200, {"data": {"data": {"evidence_keys": KEYS}, "metadata": {"version": 3}}})
            if self.path.startswith("/metadata/identity/oauth2/token"):
                assert self.headers.get("Metadata") == "true"
                return self._send(200, {"access_token": "mi-token"})
            if self.path.startswith("/secrets/dlp-evidence-keys"):
                assert "api-version=7.4" in self.path
                ok = self.headers.get("Authorization") in ("Bearer mi-token", "Bearer sp-token")
                return self._send(200 if ok else 401, {"value": KEYS} if ok else {})
            self._send(404, {})

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n)
            seen.append(("POST", self.path, dict(self.headers), body))
            if self.path.endswith("/oauth2/v2.0/token"):
                return self._send(200, {"access_token": "sp-token"})
            if self.headers.get("X-Amz-Target") == "secretsmanager.GetSecretValue":
                assert self.headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDSYNTH/")
                assert json.loads(body) == {"SecretId": "dlp/evidence-keys"}
                return self._send(200, {"SecretString": json.dumps({"evidence_keys": KEYS})})
            self._send(404, {})

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", seen
    srv.shutdown()


def test_vault_kv2(mock):
    base, _ = mock
    assert load_keys(f"vault:{base}/v1/secret/data/dlp#evidence_keys", {"VAULT_TOKEN": "s.synthetic"}) == KEYS
    with pytest.raises(KeySourceError, match="HTTP 403"):
        load_keys(f"vault:{base}/v1/secret/data/dlp", {"VAULT_TOKEN": "wrong"})
    with pytest.raises(KeySourceError, match="VAULT_TOKEN"):
        load_keys(f"vault:{base}/v1/secret/data/dlp", {})


def test_azure_key_vault_managed_identity_and_client_secret(mock):
    base, seen = mock
    url = f"azkv:{base}/secrets/dlp-evidence-keys"
    assert load_keys(url, {"DLP_AZURE_IMDS": base}) == KEYS
    env = {"AZURE_TENANT_ID": "tenant-1", "AZURE_CLIENT_ID": "app-1", "AZURE_CLIENT_SECRET": "synthetic",
           "AZURE_AUTHORITY_HOST": base}
    assert load_keys(url, env) == KEYS
    tok = [s for s in seen if s[0] == "POST" and s[1] == "/tenant-1/oauth2/v2.0/token"][0]
    assert b"scope=https%3A%2F%2Fvault.azure.net%2F.default" in tok[3]


def test_aws_secrets_manager(mock):
    base, _ = mock
    env = {"AWS_ACCESS_KEY_ID": "AKIDSYNTH", "AWS_SECRET_ACCESS_KEY": "synthetic-secret", "DLP_AWS_SM_ENDPOINT": base + "/"}
    assert load_keys("awssm://eu-west-1/dlp/evidence-keys", env) == KEYS
    with pytest.raises(KeySourceError, match="AWS_ACCESS_KEY_ID"):
        load_keys("awssm://eu-west-1/dlp/evidence-keys", {})


def test_sigv4_matches_the_aws_published_example():
    """AWS SigV4 test suite 'get-vanilla' (AKIDEXAMPLE, 20150830T123600Z, us-east-1, service)."""
    h = sigv4_headers("GET", "https://example.amazonaws.com/", "us-east-1", "service", b"", {},
                      "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                      now=dt.datetime(2015, 8, 30, 12, 36, 0, tzinfo=dt.timezone.utc))
    assert h["Authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
                                  "SignedHeaders=host;x-amz-date, "
                                  "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


def test_settings_load_keys_from_the_key_manager(mock):
    base, _ = mock
    s = Settings.from_env({"DLP_EVIDENCE_KEYS_FROM": f"vault:{base}/v1/secret/data/dlp", "VAULT_TOKEN": "s.synthetic"})
    assert [k.decode() for k in s.evidence_keys] == KEYS.split(",")
    with pytest.raises(ConfigError, match="DLP_EVIDENCE_KEYS_FROM"):
        Settings.from_env({"DLP_EVIDENCE_KEYS_FROM": "ftp://nope"})
    # explicit keys win over the key manager
    assert Settings.from_env({"DLP_EVIDENCE_KEYS": "x", "DLP_EVIDENCE_KEYS_FROM": "ftp://nope"}).evidence_keys == [b"x"]
