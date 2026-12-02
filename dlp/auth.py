"""Authentication: OIDC access tokens (SSO) and/or static bearer tokens (service accounts, local dev).

OIDC works with any standards-compliant IdP: Keycloak, Microsoft Entra ID, Okta, Amazon Cognito, Google,
Alibaba Cloud IDaaS. Tokens are verified locally against the IdP's JWKS (cached): signature (RS/PS/ES only,
never `none`/HS*), `iss`, `aud`, `exp`, `nbf`, `iat`. IdP roles/groups are mapped to DLP roles through an
explicit allow-list (DLP_OIDC_ROLE_MAP); anything unmapped grants nothing.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from typing import Any

import jwt

from .config import OidcConfig
from .models import Channel
from .rbac import HUMAN_ROLES, Directory, Principal

log = logging.getLogger("dlp.auth")
ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"]


def _claim(claims: dict, path: str) -> Any:
    cur: Any = claims
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


class OidcVerifier:
    def __init__(self, cfg: OidcConfig, fetch=None):
        self.cfg = cfg
        self._fetch = fetch or self._http_json
        self._lock = threading.Lock()
        self._meta: dict | None = None
        self._jwks_client: jwt.PyJWKClient | None = None
        self._last_refresh = 0.0
        self.refresh_min_interval = 60.0          # seconds; bounds JWKS refetches triggered by unknown kids

    @staticmethod
    def _http_json(url: str) -> dict:
        with urllib.request.urlopen(url, timeout=5) as r:      # noqa: S310 - https URL from operator config
            return json.loads(r.read())

    def metadata(self) -> dict:
        with self._lock:
            if self._meta is None:
                meta = self._fetch(self.cfg.issuer + "/.well-known/openid-configuration")
                if meta.get("issuer", "").rstrip("/") != self.cfg.issuer:
                    raise RuntimeError("OIDC discovery issuer mismatch")
                self._meta = meta
            return self._meta

    def _jwks(self) -> jwt.PyJWKClient:
        if self._jwks_client is None:
            url = self.cfg.jwks_url or self.metadata()["jwks_uri"]
            self._jwks_client = jwt.PyJWKClient(url, cache_keys=True, lifespan=3600)
        return self._jwks_client

    def _signing_key(self, token: str):
        """Look up the signing key; on an unknown `kid` (IdP key rotation) refetch the JWKS once, rate-limited
        so that forged tokens with random kids cannot make us hammer the IdP."""
        try:
            return self._jwks().get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientError:
            now = time.monotonic()
            with self._lock:
                if now - self._last_refresh < self.refresh_min_interval:
                    raise
                self._last_refresh = now
                self._jwks_client = None                     # drop cached key set
            return self._jwks().get_signing_key_from_jwt(token).key

    def browser_config(self) -> dict:
        m = self.metadata()
        return {"authorization_endpoint": m["authorization_endpoint"], "token_endpoint": m["token_endpoint"],
                "end_session_endpoint": m.get("end_session_endpoint"), "client_id": self.cfg.client_id,
                "scope": self.cfg.scope, "acr_values": self.cfg.acr_values}

    def verify(self, token: str) -> Principal | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in ALLOWED_ALGS:
                return None
            key = self._signing_key(token)
            claims = jwt.decode(token, key, algorithms=ALLOWED_ALGS, audience=self.cfg.audience,
                                issuer=self.cfg.issuer, leeway=60,
                                options={"require": ["exp", "iat", "iss", "aud"]})
        except Exception as e:  # noqa: BLE001 - any verification failure => unauthenticated
            log.info("oidc token rejected: %s", type(e).__name__)
            return None
        if self.cfg.require_mfa and not self.mfa_satisfied(claims):
            log.info("oidc token rejected: no MFA in amr/acr (amr=%s acr=%s)", claims.get("amr"), claims.get("acr"))
            return None
        user = next((claims[c] for c in self.cfg.username_claims if claims.get(c)), None)
        idp_roles = _claim(claims, self.cfg.roles_claim) or []
        if isinstance(idp_roles, str):
            idp_roles = [idp_roles]
        roles = sorted({r for ir in idp_roles for r in self.cfg.role_map.get(str(ir), [])})
        channels: list[str] = []
        if self.cfg.channels_claim:
            ch = _claim(claims, self.cfg.channels_claim) or []
            channels = [c for c in ([ch] if isinstance(ch, str) else ch) if c in {x.value for x in Channel}]
            if ch and not channels:
                roles = []          # claim present but nothing valid -> fail closed
        mfa_at = claims.get("auth_time") or claims.get("iat")
        return Principal(str(user), roles, channels, auth_method="sso", mfa_at=float(mfa_at) if mfa_at else None)

    def mfa_satisfied(self, claims: dict) -> bool:
        amr = claims.get("amr") or []
        amr = [amr] if isinstance(amr, str) else amr
        return bool(set(map(str, amr)) & set(self.cfg.mfa_amr)) or str(claims.get("acr", "")) in self.cfg.mfa_acr


class Authenticator:
    """Routes a bearer token to the right verifier:
         dlps_...    -> local console session (password + TOTP already proven)
         a.b.c (JWT) -> OIDC access token (MFA proven via amr/acr)
         other       -> static token from users.yaml. Human roles are refused unless
                        DLP_ALLOW_STATIC_HUMAN_TOKENS=1 (development only), so only service accounts
                        (ingest_service) can use static tokens in production.
    """

    def __init__(self, directory: Directory | None, oidc: OidcVerifier | None, accounts=None,
                 allow_static_human: bool = True):
        self.directory = directory
        self.oidc = oidc
        self.accounts = accounts
        self.allow_static_human = allow_static_human
        self.device = None          # set by the app: AgentService.authenticate_device

    def authenticate(self, token: str | None) -> Principal | None:
        if not token:
            return None
        if token.startswith("dlps_"):
            return self.accounts.authenticate(token) if self.accounts else None
        if token.startswith("dlpd_"):                  # per-device agent credential (enrollment)
            return self.device(token) if self.device else None
        if self.oidc and token.count(".") == 2:
            return self.oidc.verify(token)
        if self.directory:
            p = self.directory.authenticate(token)
            if p and not self.allow_static_human and set(p.roles) & HUMAN_ROLES:
                log.warning("static token for human user %s refused: MFA sign-in required", p.username)
                return None
            return p
        return None
