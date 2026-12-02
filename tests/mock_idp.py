"""A tiny standards-shaped OpenID Connect provider for tests (discovery, JWKS, authorize, token + PKCE S256).

Not a security implementation - it exists so the app's real verification code and the browser's real PKCE
flow can be exercised end-to-end without network access.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def new_key(kid: str):
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return k, jwk


class MockIdP:
    def __init__(self, audience: str = "dlp-console"):
        self.audience = audience
        self.keys = {}
        self.add_key("k1")
        self.active_kid = "k1"
        self.codes: dict[str, dict] = {}
        self.user_claims = {"preferred_username": "sso.analyst@acme.example", "roles": ["dlp-analyst"],
                            "amr": ["pwd", "mfa"]}
        self.token_requests = 0
        idp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj, extra=None):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Allow-Methods", "POST")
                self.end_headers()

            def do_GET(self):
                u = urlparse(self.path)
                if u.path == "/.well-known/openid-configuration":
                    return self._json(200, idp.discovery())
                if u.path == "/jwks":
                    return self._json(200, {"keys": [j for _, j in idp.keys.values()]})
                if u.path == "/authorize":
                    q = {k: v[0] for k, v in parse_qs(u.query).items()}
                    assert q["response_type"] == "code" and q["code_challenge_method"] == "S256"
                    assert q["client_id"] == idp.audience
                    code = secrets.token_urlsafe(16)
                    idp.codes[code] = q
                    loc = q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]})
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.end_headers()
                    return
                self._json(404, {"error": "not_found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
                idp.token_requests += 1
                req = idp.codes.pop(form.get("code", ""), None)
                if not req:
                    return self._json(400, {"error": "invalid_grant"})
                verifier = form.get("code_verifier", "")
                chal = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                if chal != req["code_challenge"] or form.get("redirect_uri") != req["redirect_uri"]:
                    return self._json(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                return self._json(200, {"access_token": idp.token(), "token_type": "Bearer", "expires_in": 300})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add_key(self, kid):
        self.keys[kid] = new_key(kid)

    def discovery(self):
        return {"issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
                "token_endpoint": self.issuer + "/token", "jwks_uri": self.issuer + "/jwks",
                "end_session_endpoint": self.issuer + "/logout"}

    def token(self, kid=None, exp_in=300, **override):
        kid = kid or self.active_kid
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.audience, "iat": now, "nbf": now, "exp": now + exp_in,
                  "auth_time": now, "sub": "u-1", **self.user_claims}
        claims.update(override)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.keys[kid][0], algorithm="RS256", headers={"kid": kid})

    def close(self):
        self.server.shutdown()
