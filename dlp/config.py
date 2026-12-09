"""Runtime configuration from environment variables (12-factor), with production safety checks.

Every cloud deployment sets these through Kubernetes ConfigMaps/Secrets (see deploy/).

| Variable                  | Purpose                                                                    |
|---------------------------|----------------------------------------------------------------------------|
| DLP_ENV                   | development (default) or production                                        |
| DLP_DATABASE_URL          | postgresql://user:pass@host:5432/db?sslmode=verify-full  (sqlite:/// = dev) |
| DLP_EVIDENCE_KEYS         | comma-separated Fernet keys; first encrypts, all decrypt (key rotation)    |
| DLP_AGENT_REQUIRE_ENROLLMENT | 1 (production default): agents must enroll and use per-device credentials   |
| DLP_AGENT_SIGNING_KEY     | Ed25519 seed for endpoint-agent approval codes (production; gen-agent-key) |
| DLP_EVIDENCE_KEY          | single-key form of the above                                               |
| DLP_EVIDENCE_KEYS_FROM    | fetch the keys at start-up: vault:URL#field, azkv:SECRET-URL or            |
|                           | awssm://REGION/SECRET-ID (dlp/keysource.py; untested against real services) |
| DLP_USERS_FILE            | static users/service-account token hashes (optional when OIDC is used)     |
| DLP_DIRECTORY_FILE        | JSON dump of users/groups for policy (file loader, not live IdP sync)     |
| DLP_SCIM_FILE             | optional SCIM 2.0 dump merged with the JSON directory                      |
| DLP_DIRECTORY_ROLE_MAP    | JSON {"directory-group": ["analyst", ...]} onto existing RBAC roles        |
| DLP_OIDC_ISSUER           | enables SSO: e.g. https://keycloak.example/realms/corp                     |
| DLP_OIDC_CLIENT_ID        | public client id used by the browser (PKCE)                                |
| DLP_OIDC_AUDIENCE         | expected `aud` of access tokens (default: client id)                       |
| DLP_OIDC_JWKS_URL         | optional; default from the issuer's discovery document                     |
| DLP_OIDC_ROLES_CLAIM      | dotted claim path holding IdP roles/groups (default `roles`;               |
|                           | Keycloak `realm_access.roles`, Entra `roles`, Cognito `cognito:groups`)    |
| DLP_OIDC_ROLE_MAP         | JSON {"idp-role": ["dlp-role", ...]}; unmapped IdP roles grant nothing     |
| DLP_OIDC_CHANNELS_CLAIM   | optional claim restricting channels, e.g. `dlp_channels`                   |
| DLP_OIDC_SCOPE            | default `openid profile email`                                             |
| DLP_TRUSTED_PROXY_HOPS    | number of reverse proxies / load balancers in front (X-Forwarded-*)        |
| DLP_HSTS                  | 1 = send Strict-Transport-Security (set when served over HTTPS)            |
| DLP_LOG_FORMAT            | json (default in production) or text                                       |
| DLP_DEV_MODE              | 1 = dev helpers (forbidden in production)                                  |
| DLP_REQUIRE_MFA           | 1 (default; cannot be 0 in production): every human sign-in needs MFA      |
| DLP_LOCAL_ACCOUNTS        | 1 (default): built-in console accounts (password + TOTP authenticator)     |
| DLP_ALLOW_STATIC_HUMAN_TOKENS | dev only: bearer tokens for human roles (bypass MFA); 0 in production  |
| DLP_STEP_UP_SECONDS       | 900: sensitive actions need an MFA proof younger than this                 |
| DLP_SESSION_IDLE_MINUTES  | 15: console session idle timeout (production: must be <= 15, PCI DSS 8.2.8)   |
| DLP_SESSION_MAX_HOURS     | 12: console session absolute lifetime                                      |
| DLP_OIDC_MFA_AMR          | SSO: `amr` values accepted as MFA (default mfa,otp,totp,hwk,swk,fido,sc)   |
| DLP_OIDC_MFA_ACR          | SSO: `acr` values accepted as MFA (e.g. Keycloak LoA "2", or a URN)        |
| DLP_OIDC_ACR_VALUES       | SSO: acr_values sent in the browser's authorization request (ask for MFA)  |
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ConfigError(RuntimeError):
    pass


@dataclass
class OidcConfig:
    issuer: str
    client_id: str
    audience: str
    jwks_url: str | None = None
    roles_claim: str = "roles"
    channels_claim: str | None = None
    role_map: dict[str, list[str]] = field(default_factory=dict)
    scope: str = "openid profile email"
    require_mfa: bool = True
    mfa_amr: frozenset = frozenset({"mfa", "otp", "totp", "hwk", "swk", "fido", "sc"})
    mfa_acr: frozenset = frozenset()
    acr_values: str | None = None
    username_claims: tuple[str, ...] = ("preferred_username", "email", "upn", "sub")


@dataclass
class Settings:
    env: str = "development"
    database_url: str | None = None
    data_dir: Path = ROOT / "data"
    users_file: Path | None = None
    directory_file: Path | None = None
    scim_file: Path | None = None
    directory_role_map: dict[str, list[str]] = field(default_factory=dict)
    evidence_keys: list[bytes] = field(default_factory=list)
    evidence_keys_from: str | None = None
    dev_mode: bool = False
    proxy_hops: int = 0
    hsts: bool = False
    log_format: str = "text"
    oidc: OidcConfig | None = None
    saml: "SamlConfig | None" = None
    require_mfa: bool = True
    local_accounts: bool = True
    allow_static_human_tokens: bool = True
    step_up_seconds: int = 900
    session_idle_minutes: int = 15             # PCI DSS 8.2.8
    agent_require_enrollment: bool = False     # production default True: agents must use per-device credentials
    session_max_hours: int = 12
    go_api_url: str | None = None
    legacy_console: bool = False

    @property
    def production(self) -> bool:
        return self.env == "production"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        e = dict(os.environ if env is None else env)
        s = cls()
        s.env = e.get("DLP_ENV", "development").lower()
        if s.env not in ("development", "production"):
            raise ConfigError("DLP_ENV must be development or production")
        s.data_dir = Path(e.get("DLP_DATA_DIR", ROOT / "data"))
        s.database_url = e.get("DLP_DATABASE_URL") or None
        uf = e.get("DLP_USERS_FILE")
        if uf:
            s.users_file = Path(uf)
        elif not s.production and (ROOT / "config" / "users.yaml").exists():
            s.users_file = ROOT / "config" / "users.yaml"
        df = e.get("DLP_DIRECTORY_FILE")
        if df:
            s.directory_file = Path(df)
        elif not s.production and (ROOT / "fixtures" / "identity" / "directory.json").exists():
            s.directory_file = ROOT / "fixtures" / "identity" / "directory.json"
        sf = e.get("DLP_SCIM_FILE")
        if sf:
            s.scim_file = Path(sf)
        try:
            dmap = json.loads(e.get("DLP_DIRECTORY_ROLE_MAP", "{}") or "{}")
        except json.JSONDecodeError as ex:
            raise ConfigError(f"DLP_DIRECTORY_ROLE_MAP is not valid JSON: {ex}") from ex
        if not isinstance(dmap, dict) or not all(isinstance(v, list) for v in dmap.values()):
            raise ConfigError('DLP_DIRECTORY_ROLE_MAP must look like {"directory-group": ["analyst"]}')
        s.directory_role_map = dmap
        keys = e.get("DLP_EVIDENCE_KEYS") or e.get("DLP_EVIDENCE_KEY") or ""
        if not keys and e.get("DLP_EVIDENCE_KEYS_FROM"):         # key manager (dlp/keysource.py)
            from .keysource import KeySourceError, load_keys
            try:
                keys = load_keys(e["DLP_EVIDENCE_KEYS_FROM"], e)
            except KeySourceError as ex:
                raise ConfigError(f"DLP_EVIDENCE_KEYS_FROM: {ex}") from None
        s.evidence_keys = [k.strip().encode() for k in keys.split(",") if k.strip()]
        s.evidence_keys_from = e.get("DLP_EVIDENCE_KEYS_FROM") or None
        s.dev_mode = e.get("DLP_DEV_MODE") == "1"
        if s.dev_mode and not e.get("DLP_WEBHOOK_URL") and not e.get("DLP_SIEM_SYSLOG"):
            # Dev-only breach-notification channel so PDPA s.44A checks see a configured alert path.
            os.environ.setdefault("DLP_WEBHOOK_URL", "http://127.0.0.1:9/dlp-dev-breach-notify-stub")
        s.proxy_hops = int(e.get("DLP_TRUSTED_PROXY_HOPS", "0"))
        s.hsts = e.get("DLP_HSTS") == "1"
        s.log_format = e.get("DLP_LOG_FORMAT", "json" if s.production else "text")
        s.require_mfa = e.get("DLP_REQUIRE_MFA", "1") != "0"
        s.local_accounts = e.get("DLP_LOCAL_ACCOUNTS", "1") != "0"
        if e.get("DLP_PYTEST_STATIC_TOKENS") == "1":
            s.allow_static_human_tokens = True
        elif s.dev_mode:
            s.allow_static_human_tokens = e.get("DLP_ALLOW_STATIC_HUMAN_TOKENS", "0") == "1"
        else:
            s.allow_static_human_tokens = False
        s.step_up_seconds = int(e.get("DLP_STEP_UP_SECONDS", "900"))
        s.session_idle_minutes = int(e.get("DLP_SESSION_IDLE_MINUTES", "15"))
        s.agent_require_enrollment = e.get("DLP_AGENT_REQUIRE_ENROLLMENT", "1" if s.env == "production" else "0") == "1"
        s.session_max_hours = int(e.get("DLP_SESSION_MAX_HOURS", "12"))
        s.go_api_url = e.get("DLP_GO_API_URL") or None
        s.legacy_console = e.get("DLP_LEGACY_CONSOLE") == "1"
        if e.get("DLP_OIDC_ISSUER"):
            cid = e.get("DLP_OIDC_CLIENT_ID", "")
            try:
                role_map = json.loads(e.get("DLP_OIDC_ROLE_MAP", "{}"))
            except json.JSONDecodeError as ex:
                raise ConfigError(f"DLP_OIDC_ROLE_MAP is not valid JSON: {ex}") from ex
            if not isinstance(role_map, dict) or not all(isinstance(v, list) for v in role_map.values()):
                raise ConfigError('DLP_OIDC_ROLE_MAP must look like {"idp-role": ["analyst"]}')
            s.oidc = OidcConfig(
                issuer=e["DLP_OIDC_ISSUER"].rstrip("/"), client_id=cid,
                audience=e.get("DLP_OIDC_AUDIENCE", cid), jwks_url=e.get("DLP_OIDC_JWKS_URL") or None,
                roles_claim=e.get("DLP_OIDC_ROLES_CLAIM", "roles"),
                channels_claim=e.get("DLP_OIDC_CHANNELS_CLAIM") or None, role_map=role_map,
                scope=e.get("DLP_OIDC_SCOPE", "openid profile email"),
                require_mfa=s.require_mfa,
                mfa_amr=frozenset(x.strip() for x in e.get("DLP_OIDC_MFA_AMR", "mfa,otp,totp,hwk,swk,fido,sc").split(",")
                                  if x.strip()),
                mfa_acr=frozenset(x.strip() for x in e.get("DLP_OIDC_MFA_ACR", "").split(",") if x.strip()),
                acr_values=e.get("DLP_OIDC_ACR_VALUES") or None)
        if e.get("DLP_SAML_IDP_ENTITY_ID"):
            try:
                saml_map = json.loads(e.get("DLP_SAML_ROLE_MAP", "{}"))
            except json.JSONDecodeError as ex:
                raise ConfigError(f"DLP_SAML_ROLE_MAP is not valid JSON: {ex}") from ex
            if not isinstance(saml_map, dict) or not all(isinstance(v, list) for v in saml_map.values()):
                raise ConfigError('DLP_SAML_ROLE_MAP must look like {"idp-role": ["analyst"]}')
            cert = e.get("DLP_SAML_IDP_CERT", "")
            if not cert and e.get("DLP_SAML_IDP_CERT_FILE"):
                cert = Path(e["DLP_SAML_IDP_CERT_FILE"]).read_text()
            if not cert.strip():
                raise ConfigError("DLP_SAML_IDP_CERT or DLP_SAML_IDP_CERT_FILE required with SAML")
            from .saml_auth import SamlConfig

            s.saml = SamlConfig(
                entity_id=e.get("DLP_SAML_ENTITY_ID", "dlp-console"),
                acs_url=e.get("DLP_SAML_ACS_URL", "http://127.0.0.1:8080/api/auth/saml/acs"),
                idp_entity_id=e["DLP_SAML_IDP_ENTITY_ID"],
                idp_sso_url=e.get("DLP_SAML_IDP_SSO_URL", ""),
                idp_cert_pem=cert,
                role_map=saml_map,
            )
        if s.production and e.get("DLP_ALLOW_STATIC_HUMAN_TOKENS") == "1":
            raise ConfigError("DLP_ALLOW_STATIC_HUMAN_TOKENS=1 is not allowed in production (it bypasses MFA)")
        s.validate()
        return s

    def validate(self) -> None:
        from .rbac import HUMAN_ROLES, ROLES
        if self.oidc:
            if not self.oidc.audience:
                raise ConfigError("DLP_OIDC_AUDIENCE (or DLP_OIDC_CLIENT_ID) is required with DLP_OIDC_ISSUER")
            if self.production and not self.oidc.issuer.startswith("https://"):
                raise ConfigError("DLP_OIDC_ISSUER must be https:// in production")
            bad = sorted({r for v in self.oidc.role_map.values() for r in v} - set(ROLES))
            if bad:
                raise ConfigError(f"DLP_OIDC_ROLE_MAP maps to unknown DLP roles: {bad}")
        bad_dir = sorted({r for v in self.directory_role_map.values() for r in v} - set(ROLES))
        if bad_dir:
            raise ConfigError(f"DLP_DIRECTORY_ROLE_MAP maps to unknown DLP roles: {bad_dir}")
        svc_dir = sorted({r for v in self.directory_role_map.values() for r in v} - HUMAN_ROLES)
        if svc_dir:
            raise ConfigError(f"DLP_DIRECTORY_ROLE_MAP cannot grant service roles: {svc_dir}")
        if not self.production:
            return
        problems = []
        if not self.database_url or not self.database_url.startswith(("postgresql://", "postgres://")):
            problems.append("DLP_DATABASE_URL must be a PostgreSQL URL in production")
        if not self.evidence_keys:
            problems.append("DLP_EVIDENCE_KEYS is required in production (inject from your cloud secret manager)")
        if self.dev_mode:
            problems.append("DLP_DEV_MODE=1 is not allowed in production")
        if not self.oidc and not self.saml and not self.local_accounts:
            problems.append("configure SSO (OIDC or SAML) and/or DLP_LOCAL_ACCOUNTS=1 for console sign-in")
        if not self.require_mfa:
            problems.append("DLP_REQUIRE_MFA=0 is not allowed in production")
        if self.allow_static_human_tokens:
            problems.append("DLP_ALLOW_STATIC_HUMAN_TOKENS=1 is not allowed in production (it bypasses MFA)")
        if self.oidc and self.require_mfa and not (self.oidc.mfa_amr or self.oidc.mfa_acr):
            problems.append("SSO with MFA required needs DLP_OIDC_MFA_AMR or DLP_OIDC_MFA_ACR")
        if self.saml:
            bad = sorted({r for v in self.saml.role_map.values() for r in v} - set(ROLES))
            if bad:
                problems.append(f"DLP_SAML_ROLE_MAP maps to unknown DLP roles: {bad}")
            if self.production and self.saml.idp_sso_url and not self.saml.idp_sso_url.startswith("https://"):
                problems.append("DLP_SAML_IDP_SSO_URL must be https:// in production")
        if self.session_idle_minutes > 15:
            problems.append("DLP_SESSION_IDLE_MINUTES must be <= 15 in production (PCI DSS 8.2.8)")
        if problems:
            raise ConfigError("invalid production configuration:\n  - " + "\n  - ".join(problems))
