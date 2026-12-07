"""Role-based access control.

Permissions are coarse verbs; roles are bundles of verbs; users have roles
and an optional channel scope (an analyst for email only sees email
incidents). In production, identities and group->role mapping come from the
IdP via OIDC (e.g. Keycloak / Entra ID); the prototype uses hashed bearer
tokens from config/users.yaml.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PERMS = {
    "incident.read",          # list/view incidents (redacted)
    "incident.update",        # assign, change status, comment
    "evidence.reveal",        # decrypt unredacted evidence (reason required, audited)
    "evidence.content",       # read captured full content, when enabled by policy (reason + MFA, audited)
    "policy.read",
    "policy.draft",           # submit + test policy versions
    "policy.approve",         # activate a version / enable enforcement / rollback (not own drafts)
    "audit.read",
    "retention.purge",
    "user.manage",            # create / disable / unlock console users, reset their MFA or password
    "connector.manage",       # simulate outages, view health
    "ingest",                 # connectors / service accounts push events
    "report.read",            # management reports (aggregates of redacted data, channel-scoped)
    "report.export",          # CSV export of reports / incident lists (audited)
    "compliance.read",        # PCI DSS control status, PAN discovery, evidence pack
    "compliance.manage",      # media sanitisation register, compliance evidence writes
    "agent.manage",           # endpoint agent fleet; request an uninstall/stop code
    "agent.approve",          # approve another person's uninstall/stop request (two-person rule)
    "response.ticket",       # create ITSM ticket from an incident (audited)
    "response.isolate",      # queue endpoint network isolation / release (audited)
    "integrations.manage",   # SIEM destination configuration (admin)
}

ROLES: dict[str, set[str]] = {
    "viewer": {"incident.read", "report.read"},
    "analyst": {"incident.read", "incident.update", "report.read", "report.export"},
    "investigator": {"incident.read", "incident.update", "evidence.reveal", "evidence.content", "report.read",
                     "report.export", "response.ticket", "response.isolate"},
    "policy_author": {"incident.read", "policy.read", "policy.draft", "report.read"},
    "policy_approver": {"incident.read", "policy.read", "policy.approve", "report.read"},
    "auditor": {"incident.read", "policy.read", "audit.read", "report.read", "report.export", "compliance.read"},
    "admin": {"incident.read", "policy.read", "policy.draft", "audit.read", "retention.purge", "connector.manage",
              "report.read", "report.export", "user.manage", "compliance.read", "compliance.manage", "agent.manage",
              "agent.approve", "response.ticket", "response.isolate", "integrations.manage"},
    "ingest_service": {"ingest"},
    "user_admin": {"user.manage", "agent.manage", "agent.approve"},
}
HUMAN_ROLES = set(ROLES) - {"ingest_service"}


@dataclass
class Principal:
    username: str
    roles: list[str]
    channels: list[str] = field(default_factory=list)   # empty = all channels
    auth_method: str = "static"                          # static | local-mfa | sso
    mfa_at: float | None = None                          # epoch seconds of the last MFA proof (step-up checks)

    @property
    def perms(self) -> set[str]:
        out: set[str] = set()
        for r in self.roles:
            out |= ROLES.get(r, set())
        return out

    def can(self, perm: str) -> bool:
        return perm in self.perms

    def can_see_channel(self, channel: str) -> bool:
        return not self.channels or channel in self.channels


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Directory:
    """Static token accounts (service accounts in production). Optional `expires: YYYY-MM-DD` per account:
    an expired token is refused (PCI DSS 8.3.9 / 8.6.3 - periodic rotation of system/application credentials)."""

    def __init__(self, users: dict[str, dict]):
        import datetime as _dt
        self._by_hash: dict[str, Principal] = {}
        self._expires: dict[str, _dt.date | None] = {}
        for name, u in users.items():
            for r in u.get("roles", []):
                if r not in ROLES:
                    raise ValueError(f"user {name}: unknown role {r}")
            self._by_hash[u["token_sha256"]] = Principal(name, u.get("roles", []), u.get("channels", []))
            exp = u.get("expires")
            self._expires[name] = (exp if isinstance(exp, _dt.date) else _dt.date.fromisoformat(str(exp))) \
                if exp else None

    def accounts(self) -> list[dict]:
        return [{"username": p.username, "roles": p.roles, "channels": p.channels,
                 "expires": (self._expires.get(p.username) or None) and self._expires[p.username].isoformat()}
                for p in self._by_hash.values()]

    @classmethod
    def from_file(cls, path: str | Path) -> "Directory":
        return cls((yaml.safe_load(Path(path).read_text()) or {}).get("users", {}))

    def authenticate(self, token: str | None) -> Principal | None:
        if not token:
            return None
        import datetime as _dt
        h = token_hash(token)
        for k, p in self._by_hash.items():
            if hmac.compare_digest(k, h):
                exp = self._expires.get(p.username)
                if exp and _dt.datetime.now(_dt.timezone.utc).date() > exp:
                    return None
                return p
        return None
