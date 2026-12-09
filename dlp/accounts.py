"""Local console accounts with mandatory MFA (password + TOTP), server-side sessions, lockout, recovery codes.

Login state machine (each step returns a short-lived, single-purpose token):

  POST /api/auth/login {username, password[, new_password]}
     -> password_change_required        (temporary password: new_password must be supplied)
     -> enroll_required + enroll_token  (no authenticator yet: enroll before any access)
     -> mfa_required + mfa_token        (enrolled: prove the second factor)
  POST /api/auth/mfa/enroll/start  (enroll_token)  -> secret + otpauth URI (+ QR SVG when segno installed)
  POST /api/auth/mfa/enroll/finish (enroll_token, code) -> session + 10 recovery codes (shown once)
  POST /api/auth/mfa/verify (mfa_token, code | recovery_code) -> session
  POST /api/auth/step-up (session, code) -> refreshes the MFA time used by sensitive actions

Only a `full` session authenticates API calls. Failed passwords AND failed codes count toward lockout.
Responses never reveal whether a username exists.
"""
from __future__ import annotations

import datetime as dt
import json
import time
from dataclasses import dataclass
from typing import Any

from . import mfa
from .db import IntegrityError
from .rbac import ROLES, Principal
from .store import Store

# PCI DSS v4.0.1 Req 8 parameters (see docs/PCI-DSS.md)
MAX_FAILURES = 5          # 8.3.4: lock after <= 10 invalid attempts
LOCK_MINUTES = 30         # 8.3.4: lockout >= 30 minutes (or until an administrator unlocks)
PASSWORD_HISTORY = 4      # 8.3.7: new password differs from the last four
INACTIVE_DAYS = 90        # 8.2.6: inactive accounts disabled within 90 days
ACCESS_REVIEW_DAYS = 182  # 7.2.4: user accounts and privileges reviewed at least every six months
PENDING_MINUTES = 5
ENROLL_MINUTES = 10
GENERIC = "invalid username, password or code"


class AuthError(Exception):
    def __init__(self, msg: str = GENERIC, status: int = 401):
        super().__init__(msg)
        self.status = status


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="seconds")


def _t(s: str | None) -> dt.datetime | None:
    return dt.datetime.fromisoformat(s) if s else None


@dataclass
class SessionPolicy:
    idle_minutes: int = 15                      # PCI DSS 8.2.8
    max_hours: int = 12


class AccountService:
    def __init__(self, store: Store, policy: SessionPolicy | None = None):
        self.store = store
        self.db = store.db
        self.policy = policy or SessionPolicy()
        self._f = store._fernet
        self.clock = time.time                  # TOTP time source (injectable for tests)

    # ------------------------------------------------------------------ users
    def _user(self, username: str) -> dict | None:
        rows = self.db.execute("SELECT * FROM console_users WHERE username = ?", ((username or "").lower(),))
        if not rows:
            return None
        u = dict(rows[0])
        u["roles"], u["channels"] = json.loads(u["roles"]), json.loads(u["channels"])
        u["disabled"], u["must_change_password"] = bool(u["disabled"]), bool(u["must_change_password"])
        return u

    def create_user(self, username: str, roles: list[str], channels: list[str] | None, actor: str) -> str:
        username = (username or "").strip().lower()
        if not username or len(username) > 128:
            raise ValueError("username required")
        bad = [r for r in roles if r not in ROLES or r == "ingest_service"]
        if bad or not roles:
            raise ValueError(f"invalid roles {bad or roles}; console users need human roles")
        pw = mfa.temp_password()
        now = _iso(_now())
        try:
            self.db.execute("INSERT INTO console_users(username, password_hash, roles, channels, must_change_password, "
                            "created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                            (username, mfa.hash_password(pw), json.dumps(sorted(set(roles))),
                             json.dumps(channels or []), True, now, now))
        except IntegrityError:
            raise ValueError("user already exists")
        self.store.audit(actor, "user.create", username, roles=roles, channels=channels or [])
        return pw

    def list_users(self) -> list[dict]:
        out = []
        for r in self.db.execute("SELECT username, roles, channels, mfa_enrolled_at, failed_attempts, locked_until, "
                                 "disabled, must_change_password, last_login_at, created_at FROM console_users "
                                 "ORDER BY username"):
            locked = r["locked_until"] and _t(r["locked_until"]) > _now()
            out.append({**r, "roles": json.loads(r["roles"]), "channels": json.loads(r["channels"]),
                        "mfa_enrolled": bool(r["mfa_enrolled_at"]), "locked": bool(locked),
                        "disabled": bool(r["disabled"]), "must_change_password": bool(r["must_change_password"]),
                        "last_login": r.get("last_login_at")})
        return out

    def _set(self, username: str, **cols: Any) -> None:
        cols["updated_at"] = _iso(_now())
        sets = ", ".join(f"{k} = ?" for k in cols)
        self.db.execute(f"UPDATE console_users SET {sets} WHERE username = ?", (*cols.values(), username))

    def _set_password(self, u: dict, new: str, *, current: str | None = None) -> None:
        """Set a new password enforcing strength (8.3.6) and history (8.3.7); keeps the last N hashes."""
        problems = mfa.password_problems(new, u["username"])
        hist = json.loads(u.get("password_history") or "[]")
        if current is not None and new == current:
            problems.append("must differ from the current password")
        elif any(mfa.verify_password(new, h) for h in ([u["password_hash"]] + hist)[:PASSWORD_HISTORY]):
            problems.append(f"must not reuse any of your last {PASSWORD_HISTORY} passwords")
        if problems:
            raise AuthError("new password rejected: " + "; ".join(problems), 400)
        hist = ([u["password_hash"]] + hist)[:PASSWORD_HISTORY - 1] if u["password_hash"] else hist
        self._set(u["username"], password_hash=mfa.hash_password(new), must_change_password=False,
                  password_history=json.dumps(hist))

    def disable_inactive(self, days: int = INACTIVE_DAYS, now: dt.datetime | None = None) -> list[str]:
        """PCI DSS 8.2.6: disable enabled accounts with no sign-in for `days` (never-used accounts count from
        creation). Returns the usernames disabled."""
        cutoff = _iso((now or _now()) - dt.timedelta(days=days))
        rows = self.db.execute("SELECT username FROM console_users WHERE disabled = ? AND "
                               "COALESCE(last_login_at, created_at) < ?", (False, cutoff))
        out = [r["username"] for r in rows]
        for name in out:
            self._set(name, disabled=True)
            self.revoke_sessions(name)
            self.store.audit("system", "user.disable", name, reason=f"inactive > {days} days (PCI DSS 8.2.6)")
        return out

    def record_access_review(self, actor: str, note: str) -> dict:
        """PCI DSS 7.2.4: record that all console accounts, roles and channel scopes were reviewed."""
        if len((note or "").strip()) < 10:
            raise ValueError("describe the review outcome (at least 10 characters)")
        snapshot = [{k: u[k] for k in ("username", "roles", "channels", "disabled")} for u in self.list_users()]
        self.store.audit(actor, "access.review", "console_users", note=note.strip()[:2000], accounts=snapshot)
        return self.access_review_status()

    def access_review_status(self) -> dict:
        rows = self.store.audit_entries(1, None, "access.review")
        last = rows[0]["ts"] if rows else None
        overdue = last is None or _now() - _t(last) > dt.timedelta(days=ACCESS_REVIEW_DAYS)
        return {"last_review_at": last, "last_reviewer": rows[0]["actor"] if rows else None,
                "interval_days": ACCESS_REVIEW_DAYS, "overdue": overdue}

    def set_roles(self, username: str, roles: list[str], actor: str, reason: str,
                  source: str = "admin") -> dict:
        """Replace human roles on an existing console user. Does not create accounts."""
        u = self._require_user(username)
        why = (reason or "").strip()
        if len(why) < 10:
            raise ValueError("give the business reason (at least 10 characters)")
        bad = [r for r in roles if r not in ROLES or r == "ingest_service"]
        if bad or not roles:
            raise ValueError(f"invalid roles {bad or roles}; console users need human roles")
        new = sorted(set(roles))
        old = list(u["roles"])
        if old == new:
            return {"username": u["username"], "roles": new, "changed": False, "before": old}
        self._set(u["username"], roles=json.dumps(new))
        self.revoke_sessions(u["username"])
        self.store.audit(actor, "user.roles", u["username"], reason=why[:2000], before=old, after=new,
                         source=source)
        return {"username": u["username"], "roles": new, "changed": True, "before": old}

    def admin_reset_mfa(self, username: str, actor: str) -> None:
        self._require_user(username)
        self._set(username, totp_secret_enc=None, totp_pending_enc=None, totp_last_step=None, mfa_enrolled_at=None,
                  recovery_hashes="[]")
        self.revoke_sessions(username)
        self.store.audit(actor, "user.mfa_reset", username)

    def admin_reset_password(self, username: str, actor: str) -> str:
        self._require_user(username)
        pw = mfa.temp_password()
        self._set(username, password_hash=mfa.hash_password(pw), must_change_password=True)
        self.revoke_sessions(username)
        self.store.audit(actor, "user.password_reset", username)
        return pw

    def admin_unlock(self, username: str, actor: str) -> None:
        self._require_user(username)
        self._set(username, failed_attempts=0, locked_until=None)
        self.store.audit(actor, "user.unlock", username)

    def admin_set_disabled(self, username: str, disabled: bool, actor: str) -> None:
        self._require_user(username)
        self._set(username, disabled=disabled)
        if disabled:
            self.revoke_sessions(username)
        self.store.audit(actor, "user.disable" if disabled else "user.enable", username)

    def _require_user(self, username: str) -> dict:
        u = self._user(username)
        if not u:
            raise ValueError("no such user")
        return u

    # ------------------------------------------------------------------ lockout
    def _check_usable(self, u: dict | None) -> None:
        if not u or u["disabled"]:
            raise AuthError()
        if u["locked_until"] and _t(u["locked_until"]) > _now():
            raise AuthError("account temporarily locked after repeated failures; try later or ask an administrator",
                            423)

    def _fail(self, u: dict | None, what: str, ip: str | None) -> None:
        if not u:
            self.store.audit("anonymous", "auth.failure", None, reason=what, ip=ip)
            return
        n = u["failed_attempts"] + 1
        locked = _iso(_now() + dt.timedelta(minutes=LOCK_MINUTES)) if n >= MAX_FAILURES else None
        self._set(u["username"], failed_attempts=0 if locked else n, locked_until=locked)
        self.store.audit(u["username"], "auth.failure", u["username"], reason=what, ip=ip, attempt=n)
        if locked:
            self.revoke_sessions(u["username"])
            self.store.audit("system", "auth.lockout", u["username"], minutes=LOCK_MINUTES)

    # ------------------------------------------------------------------ sessions
    def _new_session(self, username: str, kind: str, minutes: float, ip: str | None,
                     mfa_at: dt.datetime | None = None) -> str:
        tok = mfa.session_token()
        now = _now()
        self.db.execute("INSERT INTO console_sessions(token_hash, username, kind, created_at, expires_at, last_seen, "
                        "mfa_at, ip) VALUES (?,?,?,?,?,?,?,?)",
                        (mfa.sha256(tok), username, kind, _iso(now), _iso(now + dt.timedelta(minutes=minutes)),
                         _iso(now), _iso(mfa_at) if mfa_at else None, ip))
        return tok

    def _session(self, tok: str | None, kind: str) -> dict:
        if not tok or not tok.startswith("dlps_"):
            raise AuthError("session expired; sign in again")
        rows = self.db.execute("SELECT * FROM console_sessions WHERE token_hash = ?", (mfa.sha256(tok),))
        if not rows or rows[0]["kind"] != kind or _t(rows[0]["expires_at"]) <= _now():
            raise AuthError("session expired; sign in again")
        return dict(rows[0])

    def _drop(self, tok: str) -> None:
        self.db.execute("DELETE FROM console_sessions WHERE token_hash = ?", (mfa.sha256(tok),))

    def revoke_sessions(self, username: str) -> None:
        self.db.execute("DELETE FROM console_sessions WHERE username = ?", (username,))

    def _issue_full(self, u: dict, ip: str | None) -> str:
        now = _now()
        self._set(u["username"], failed_attempts=0, locked_until=None, last_login_at=_iso(now))
        self.store.audit(u["username"], "auth.login", u["username"], method="password+totp", ip=ip)
        return self._new_session(u["username"], "full", self.policy.max_hours * 60, ip, mfa_at=now)

    def authenticate(self, tok: str) -> Principal | None:
        """Resolve a full session token to a principal (idle and absolute timeouts enforced)."""
        rows = self.db.execute("SELECT s.*, u.roles, u.channels, u.disabled FROM console_sessions s "
                               "JOIN console_users u ON u.username = s.username WHERE s.token_hash = ?",
                               (mfa.sha256(tok),))
        if not rows:
            return None
        s = rows[0]
        now = _now()
        if s["kind"] != "full":
            return None                         # enroll / pending tokens never authenticate API calls (kept intact)
        if bool(s["disabled"]) or _t(s["expires_at"]) <= now or \
                now - _t(s["last_seen"]) > dt.timedelta(minutes=self.policy.idle_minutes):
            self.db.execute("DELETE FROM console_sessions WHERE token_hash = ?", (s["token_hash"],))
            return None
        if (now - _t(s["last_seen"])).total_seconds() > 60:          # throttle writes
            self.db.execute("UPDATE console_sessions SET last_seen = ? WHERE token_hash = ?", (_iso(now), s["token_hash"]))
        return Principal(s["username"], json.loads(s["roles"]), json.loads(s["channels"]),
                         auth_method="local-mfa", mfa_at=_t(s["mfa_at"]).timestamp() if s["mfa_at"] else None)

    def logout(self, tok: str) -> None:
        if tok and tok.startswith("dlps_"):
            self._drop(tok)

    def login_sso(self, p: Principal, ip: str | None) -> str:
        """Issue a full console session after SAML (or similar) SSO proof at the IdP."""
        username = (p.username or "").strip().lower()
        if not username:
            raise AuthError("invalid SSO principal")
        u = self._user(username)
        now = _now()
        if not u:
            self.db.execute(
                "INSERT INTO console_users(username, password_hash, roles, channels, must_change_password, "
                "mfa_enrolled_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (username, mfa.hash_password(mfa.temp_password()), json.dumps(sorted(set(p.roles))),
                 json.dumps(p.channels or []), False, _iso(now), _iso(now), _iso(now)),
            )
            u = self._user(username)
        else:
            self._check_usable(u)
            self._set(username, roles=json.dumps(sorted(set(p.roles))), failed_attempts=0, locked_until=None,
                      last_login_at=_iso(now))
        self.store.audit(username, "auth.login", username, method="saml", ip=ip)
        mfa_at = now if p.mfa_at else now
        return self._new_session(username, "full", self.policy.max_hours * 60, ip, mfa_at=mfa_at)

    # ------------------------------------------------------------------ login flow
    def login(self, username: str, password: str, new_password: str | None, ip: str | None) -> dict:
        u = self._user(username)
        if not mfa.verify_password(password or "", u["password_hash"] if u else None):
            locked = u and u["locked_until"] and _t(u["locked_until"]) > _now()
            if not locked:                       # while locked, wrong passwords neither count nor reveal the lock
                self._fail(u, "bad_password", ip)
            raise AuthError()
        self._check_usable(u)
        if u["must_change_password"]:
            if not new_password:
                return {"status": "password_change_required"}
            self._set_password(u, new_password, current=password)
            self.store.audit(u["username"], "user.password_change", u["username"], forced=True)
        if not u["mfa_enrolled_at"]:
            return {"status": "enroll_required", "enroll_token": self._new_session(u["username"], "enroll",
                                                                                   ENROLL_MINUTES, ip)}
        return {"status": "mfa_required", "mfa_token": self._new_session(u["username"], "pending_mfa",
                                                                         PENDING_MINUTES, ip)}

    def enroll_start(self, tok: str) -> dict:
        s = self._session(tok, "enroll")
        secret = mfa.new_secret()
        self._set(s["username"], totp_pending_enc=self._f.encrypt(secret.encode()).decode())
        uri = mfa.otpauth_uri(s["username"], secret)
        return {"secret": secret, "otpauth_uri": uri, "qr_svg": mfa.qr_svg(uri)}

    def enroll_finish(self, tok: str, code: str, ip: str | None) -> dict:
        s = self._session(tok, "enroll")
        u = self._user(s["username"])
        self._check_usable(u)
        if not u["totp_pending_enc"]:
            raise AuthError("start enrollment first", 400)
        secret = self._f.decrypt(u["totp_pending_enc"].encode()).decode()
        step = mfa.verify_totp(secret, code, None, at=self.clock())
        if step is None:
            self._fail(u, "bad_enroll_code", ip)
            raise AuthError("code did not match; check the device clock and try again")
        codes = mfa.recovery_codes()
        self._set(u["username"], totp_secret_enc=u["totp_pending_enc"], totp_pending_enc=None, totp_last_step=step,
                  mfa_enrolled_at=_iso(_now()), recovery_hashes=json.dumps([mfa.sha256(c) for c in codes]))
        self._drop(tok)
        self.store.audit(u["username"], "user.mfa_enrolled", u["username"], method="totp")
        return {"session_token": self._issue_full(self._user(u["username"]), ip), "recovery_codes": codes}

    def _check_second_factor(self, u: dict, code: str | None, recovery_code: str | None, ip: str | None) -> str:
        if recovery_code:
            username = u["username"]
            h = mfa.sha256(recovery_code)
            # SQLite takes a write lock at BEGIN IMMEDIATE. PostgreSQL locks the user row.
            lock = " FOR UPDATE" if self.db.dialect == "postgresql" else ""
            with self.db.transaction():
                rows = self.db.execute("SELECT recovery_hashes FROM console_users WHERE username = ?" + lock, (username,))
                hashes = json.loads(rows[0]["recovery_hashes"]) if rows else []
                consumed = h in hashes
                if consumed:
                    hashes.remove(h)
                    self._set(username, recovery_hashes=json.dumps(hashes))
            if consumed:
                self.store.audit(username, "auth.recovery_code_used", username, remaining=len(hashes), ip=ip)
                return "recovery"
            self._fail(u, "bad_recovery_code", ip)
            raise AuthError()
        secret = self._f.decrypt(u["totp_secret_enc"].encode()).decode()
        step = mfa.verify_totp(secret, code or "", u["totp_last_step"], at=self.clock())
        if step is None:
            self._fail(u, "bad_totp", ip)
            raise AuthError()
        # compare-and-set so two concurrent requests cannot both use the same code
        if not self.db.execute("UPDATE console_users SET totp_last_step = ? WHERE username = ? AND "
                               "(totp_last_step IS NULL OR totp_last_step < ?) RETURNING username",
                               (step, u["username"], step)):
            self._fail(u, "totp_replay", ip)
            raise AuthError()
        return "totp"

    def verify(self, tok: str, code: str | None, recovery_code: str | None, ip: str | None) -> dict:
        s = self._session(tok, "pending_mfa")
        u = self._user(s["username"])
        self._check_usable(u)
        self._check_second_factor(u, code, recovery_code, ip)
        self._drop(tok)
        u = self._user(u["username"])
        return {"session_token": self._issue_full(u, ip),
                "recovery_codes_remaining": len(json.loads(u["recovery_hashes"]))}

    def step_up(self, session_tok: str, code: str | None, recovery_code: str | None, ip: str | None) -> None:
        s = self._session(session_tok, "full")
        u = self._user(s["username"])
        self._check_usable(u)
        self._check_second_factor(u, code, recovery_code, ip)
        self.db.execute("UPDATE console_sessions SET mfa_at = ? WHERE token_hash = ?", (_iso(_now()), s["token_hash"]))
        self.store.audit(u["username"], "auth.step_up", u["username"], ip=ip)

    def change_password(self, session_tok: str, current: str, new: str) -> None:
        s = self._session(session_tok, "full")
        u = self._user(s["username"])
        if not mfa.verify_password(current, u["password_hash"]):
            self._fail(u, "bad_password_change", None)
            raise AuthError()
        self._set_password(u, new, current=current)
        self.db.execute("DELETE FROM console_sessions WHERE username = ? AND token_hash <> ?",
                        (u["username"], s["token_hash"]))                  # sign out other sessions
        self.store.audit(u["username"], "user.password_change", u["username"])

    def regenerate_recovery(self, session_tok: str) -> list[str]:
        s = self._session(session_tok, "full")
        codes = mfa.recovery_codes()
        self._set(s["username"], recovery_hashes=json.dumps([mfa.sha256(c) for c in codes]))
        self.store.audit(s["username"], "user.recovery_codes_regenerated", s["username"])
        return codes
