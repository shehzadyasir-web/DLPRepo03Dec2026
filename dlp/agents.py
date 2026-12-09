"""Endpoint agent fleet: heartbeats, tamper reports, and approved uninstall / stop codes.

Tamper protection model (see docs/AGENT.md):
  * On the PC the agent runs as a protected Windows service: ordinary users and local administrators cannot
    stop, reconfigure or delete it, or change its files. Only SYSTEM and the IT groups named at install time
    (for example ACME\\Domain Admins, ACME\\DLP-Admins) can.
  * Anyone else needs a one-time code approved here: an admin requests it with a reason, a *different*
    person approves it (two-person rule, step-up MFA), and the server signs it with Ed25519. The code is bound
    to one agent and host, one action (uninstall | stop), expires after 60 minutes and can be used once.
    The agent only holds the public key, so it cannot forge codes.
  * Detective control: silent agents (no heartbeat) open a coverage gap, and every tamper event the agent
    reports (bad code, config changed, protection weakened, stop) is audited and shown in the console.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .genai_hosts import DEFAULT_GENAI_HOSTS, VERSION as GENAI_HOSTS_VERSION, merged_ai_domains
from .releases import ReleaseError, ReleaseMixin  # noqa: F401  (ReleaseError re-exported)
from .store import _j, utcnow

CODE_PREFIX = "DLPA1"
POLICY_PREFIX = "DLPP1"            # signed endpoint policy bundle
OVERRIDE_PREFIX = "DLPO1"          # IT-issued override for block_override rules
ENROLL_PREFIX = "dlpe_"            # enrollment token (one or more uses, expires)
DEVICE_PREFIX = "dlpd_"            # per-device credential issued at enrollment
BUNDLE_TTL_DAYS = 7                # an agent keeps enforcing a cached bundle at most this long
POLICY_STALE_MINUTES = 60          # agent still on an older bundle this long after activation -> stale
DEFAULT_AI_DOMAINS = DEFAULT_GENAI_HOSTS
CODE_MINUTES = 60
HEARTBEAT_SECONDS = 60
STALE_AFTER_SECONDS = 5 * HEARTBEAT_SECONDS        # 5 missed heartbeats -> coverage gap
ACTIONS = ("uninstall", "stop")
TAMPER_KINDS = {"update_rejected", "bad_code", "config_changed", "protection_weakened", "service_stop", "binary_changed",
                "log_integrity",
                "clock_skew", "queue_dropped", "uninstall_authorized", "stop_authorized", "inbox_missing"}


class AgentError(ValueError):
    pass


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def load_signing_key(data_dir: Path, production: bool = False) -> Ed25519PrivateKey:
    """DLP_AGENT_SIGNING_KEY = base64 of the 32-byte Ed25519 seed (from the secret manager). Development
    falls back to a key file in the data dir. Production refuses to run without the injected key."""
    env = os.environ.get("DLP_AGENT_SIGNING_KEY", "").strip()
    if env:
        return Ed25519PrivateKey.from_private_bytes(b64u_dec(env.replace("+", "-").replace("/", "_")))
    if production:
        raise AgentError("DLP_AGENT_SIGNING_KEY is not configured")
    data_dir.mkdir(parents=True, exist_ok=True)
    kf = data_dir / "agent_signing.key"
    if not kf.exists():
        kf.write_text(b64u(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())))
        os.chmod(kf, 0o600)
    return Ed25519PrivateKey.from_private_bytes(b64u_dec(kf.read_text().strip()))


def public_key_b64(key: Ed25519PrivateKey) -> str:
    return b64u(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def verify_code(code: str, pub_b64: str) -> dict:
    """Reference verifier (the agent implements the same in Go: agent/approval.go)."""
    try:
        prefix, p, s = code.strip().split(".")
        if prefix != CODE_PREFIX:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(b64u_dec(pub_b64)).verify(b64u_dec(s), f"{prefix}.{p}".encode())
        return json.loads(b64u_dec(p))
    except Exception as e:  # noqa: BLE001
        raise AgentError("invalid approval code") from e


# --------------------------------------------------------------------------- enrollment, credentials, bundle
def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _t(s) -> dt.datetime:
    t = dt.datetime.fromisoformat(str(s).replace(" ", "T").replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


class FleetMixin:
    """Mixed into AgentService: secure enrollment, per-device credentials, signed policy, override codes."""

    def create_enrollment_token(self, label: str, group: str | None, uses: int, days: int, actor: str) -> dict:
        if not (1 <= int(uses) <= 100000) or not (1 <= int(days) <= 90):
            raise AgentError("uses must be 1-100000 and days 1-90")
        if len((label or "").strip()) < 3:
            raise AgentError("label is required (e.g. 'Finance laptops Q4 rollout')")
        tok = ENROLL_PREFIX + secrets.token_urlsafe(24)
        exp = (_now() + dt.timedelta(days=int(days))).isoformat(timespec="seconds")
        self.db.execute("INSERT INTO enrollment_tokens(token_hash, label, device_group, uses_left, expires_at, "
                        "created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                        (_h(tok), label.strip()[:120], (group or None), int(uses), exp, actor, utcnow()))
        self.store.audit(actor, "agent.enrollment_token.create", label, device_group=group, uses=uses, expires_at=exp)
        return {"token": tok, "label": label, "device_group": group, "uses": uses, "expires_at": exp}

    def list_enrollment_tokens(self) -> list[dict]:
        return [{k: r[k] for k in ("label", "device_group", "uses_left", "expires_at", "created_by", "created_at",
                                   "revoked")} | {"id": r["token_hash"][:12]}
                for r in self.db.execute("SELECT * FROM enrollment_tokens ORDER BY created_at DESC LIMIT 200")]

    def revoke_enrollment_token(self, tid: str, actor: str) -> None:
        rows = [r for r in self.db.execute("SELECT token_hash FROM enrollment_tokens") if r["token_hash"].startswith(tid)]
        if len(tid) < 8 or len(rows) != 1:
            raise AgentError("no such enrollment token")
        self.db.execute("UPDATE enrollment_tokens SET revoked = ? WHERE token_hash = ?", (True, rows[0]["token_hash"]))
        self.store.audit(actor, "agent.enrollment_token.revoke", tid)

    def enroll(self, b: dict, remote: str | None = None) -> dict:
        tok = str(b.get("enrollment_token", ""))
        host = str(b.get("host", ""))[:128].upper()
        aid = str(b.get("agent_id", ""))
        vdi = bool(b.get("vdi_mode")) or str(b.get("vdi_mode", "")).lower() in ("1", "true", "yes")
        golden = str(b.get("golden_image_id") or b.get("vdi_golden_image") or "")[:128]
        session_id = str(b.get("session_id") or b.get("vdi_session_id") or "")[:128] or None
        if vdi and golden:
            existing = self.db.execute(
                "SELECT agent_id FROM agent_vdi_sessions WHERE golden_image_id = ? AND host = ?",
                (golden, host),
            )
            if existing:
                aid = existing[0]["agent_id"]
                b = dict(b)
                b["agent_id"] = aid
        if not tok.startswith(ENROLL_PREFIX) or not host or not (8 <= len(aid) <= 64) or not aid.replace("-", "").isalnum():
            raise AgentError("enrollment_token, agent_id and host are required")
        denied = None
        with self.db.transaction():
            rows = self.db.execute("SELECT * FROM enrollment_tokens WHERE token_hash = ?", (_h(tok),))
            r = rows[0] if rows else None
            if not r or r["revoked"] or int(r["uses_left"]) <= 0 or _t(r["expires_at"]) < _now():
                denied = "enrollment token is invalid, used up or expired"
            else:
                denied = self._enroll_tx(r, tok, aid, host, b, vdi=vdi, golden=golden, session_id=session_id)
        if isinstance(denied, str):
            self.store.audit("anonymous", "agent.enroll.denied", host, reason=denied, ip=remote)
            raise AgentError(denied)
        r, secret = denied
        self.store.audit(f"agent:{host}", "agent.enroll", aid, token_label=r["label"], device_group=r["device_group"],
                         ip=remote)
        return {"agent_id": aid, "credential": f"{DEVICE_PREFIX}{aid}.{secret}", "device_group": r["device_group"],
                **self.config({"device_group": r["device_group"]})}

    def _enroll_tx(self, r, tok, aid, host, b, *, vdi: bool = False, golden: str = "", session_id: str | None = None):
        secret = secrets.token_urlsafe(32)
        now = utcnow()
        ex = self.db.execute("SELECT agent_id, host, status, device_group, credential_hash FROM agents WHERE agent_id = ?", (aid,))
        if ex and ex[0]["status"] == "active" and ex[0]["host"].upper() != host:
            return "agent_id is already enrolled on another host"
        if ex and ex[0]["credential_hash"] and ex[0]["device_group"] != r["device_group"]:
            return "re-enrollment cannot change the device group"
        used = self.db.execute("UPDATE enrollment_tokens SET uses_left = uses_left - 1 WHERE token_hash = ? "
                               "AND NOT revoked AND uses_left > 0 RETURNING uses_left", (_h(tok),))
        if not used:
            return "enrollment token is invalid or used up"
        vgi = golden or r.get("vdi_golden_image") or (None if not vdi else "")
        if ex:
            self.db.execute("UPDATE agents SET host=?, device_group=?, credential_hash=?, auth_method='device_credential', "
                            "enrolled_at=?, revoked_at=NULL, status='active', last_seen=?, vdi_golden_image=?, vdi_session_id=? "
                            "WHERE agent_id=?",
                            (host, r["device_group"], _h(secret), now, now, vgi, session_id, aid))
        else:
            self.db.execute("INSERT INTO agents(agent_id, host, os, arch, version, first_seen, last_seen, device_group, "
                            "credential_hash, auth_method, enrolled_at, vdi_golden_image, vdi_session_id) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (aid, host, str(b.get("os", ""))[:64], str(b.get("arch", ""))[:16],
                             str(b.get("version", ""))[:32], now, now, r["device_group"], _h(secret),
                             "device_credential", now, vgi, session_id))
        if vdi and vgi:
            self.db.execute(
                "INSERT INTO agent_vdi_sessions(golden_image_id, host, agent_id, last_session_id, updated_at) "
                "VALUES (?,?,?,?,?) ON CONFLICT(golden_image_id, host) DO UPDATE SET agent_id=excluded.agent_id, "
                "last_session_id=excluded.last_session_id, updated_at=excluded.updated_at",
                (vgi, host, aid, session_id, now),
            )
        return r, secret

    def authenticate_device(self, token: str):
        if not token.startswith(DEVICE_PREFIX) or "." not in token:
            return None
        aid, secret = token[len(DEVICE_PREFIX):].split(".", 1)
        rows = self.db.execute("SELECT agent_id, host, device_group, credential_hash, status, update_ring FROM agents "
                               "WHERE agent_id = ?",
                               (aid,))
        if not rows or rows[0]["status"] != "active" or not rows[0]["credential_hash"]:
            return None
        if not hmac.compare_digest(rows[0]["credential_hash"], _h(secret)):
            return None
        from .rbac import Principal
        p = Principal(f"agent:{rows[0]['host']}", ["ingest_service"], [], auth_method="device")
        p.agent = {"agent_id": aid, "host": rows[0]["host"], "device_group": rows[0]["device_group"],
                   "update_ring": rows[0]["update_ring"] or "broad"}
        return p

    def revoke_device(self, aid: str, actor: str, reason: str) -> None:
        if len((reason or "").strip()) < 5:
            raise AgentError("reason required")
        if not self.db.execute("SELECT 1 FROM agents WHERE agent_id = ?", (aid,)):
            raise AgentError("no such agent")
        self.db.execute("UPDATE agents SET credential_hash = NULL, revoked_at = ?, status = 'retired' WHERE agent_id = ?",
                        (utcnow(), aid))
        self.store.close_gap(f"agent:{aid}", "credential revoked", reason)
        self.store.audit(actor, "agent.revoke", aid, reason=reason)

    # ------------------------------------------------------------------ signed endpoint policy bundle
    def policy_stale_gap_count(self) -> int:
        serial, _ = self.policy_serial()
        if not serial:
            return 0
        rows = self.db.execute(
            "SELECT COUNT(*) AS n FROM coverage_gaps WHERE resolved_at IS NULL AND connector LIKE ?",
            ("agent-policy:%",),
        )
        return int((rows or [{"n": 0}])[0].get("n") or 0)

    def policy_serial(self) -> tuple[int, int | None]:
        row = self.store.active_policy()
        if not row:
            return 0, None
        epoch = self.store.policy_epoch() or row["activated_at"] or row["created_at"]
        return int(_t(epoch).timestamp()), row["version"]

    def _policy_for(self, agent: dict | None):
        """The agent's policy: a pilot for its device group, else the active one."""
        group = (agent or {}).get("device_group")
        pilot = self.pilot_lookup(group) if (self.pilot_lookup and group) else None
        if pilot is not None:
            return pilot, pilot.version
        pol, _ = self.policy_service.current()
        return pol, getattr(pol, "version", None)

    def policy_bundle(self, agent: dict | None) -> dict:
        pol, version = self._policy_for(agent)
        serial, _ = self.policy_serial()
        group = (agent or {}).get("device_group")
        rules, used = [], set()
        for r in pol.rules:
            if not r.enabled or _endpoint() not in r.channels:
                continue
            sc = r.scope
            if sc.device_groups and group not in sc.device_groups or group and group in sc.exclude_device_groups:
                continue
            used |= set(r.identifiers)
            rules.append({"id": r.id, "name": r.name, "severity": r.severity.value, "action": r.action.value,
                          "identifiers": list(r.identifiers), "min_matches": r.min_matches,
                          "event_types": list(r.event_types), "not_event_types": list(r.not_event_types),
                          "bytes_out_gt": r.bytes_out_gt,
                          "visibility": r.visibility.value if r.visibility else None,
                          "scope": {"external_only": sc.external_only, "unapproved_devices_only": sc.unapproved_devices_only,
                                    "outside_cde": sc.outside_cde, "destinations": sc.destinations,
                                    "exclude_destinations": sc.exclude_destinations, "users": sc.users,
                                    "exclude_users": sc.exclude_users, "groups": sc.groups,
                                    "classifications": sc.classifications, "devices": sc.devices,
                                    "exclude_groups": sc.exclude_groups,
                                    "data_directions": list(sc.data_directions), "device_types": list(sc.device_types),
                                    "protocols": list(sc.protocols), "encryption_states": list(sc.encryption_states),
                                    "time_windows": list(sc.time_windows), "shadow_ai_only": sc.shadow_ai_only}})
        idents = {i: {"kind": pol.identifiers[i].kind, **pol.identifiers[i].spec,
                      "allow_values": sorted(pol.identifiers[i].allow_values)} for i in sorted(used) if i in pol.identifiers}
        ep = pol.channels[_endpoint()]
        now = _now().replace(microsecond=0)
        browser = (pol.raw.get("endpoint") or {}).get("browser", {}) if hasattr(pol, "raw") else {}
        payload = {"v": 1, "serial": serial, "policy_version": version, "issued_at": now.isoformat(),
                   "expires_at": (now + dt.timedelta(days=BUNDLE_TTL_DAYS)).isoformat(),
                   "agent_id": (agent or {}).get("agent_id"), "device_group": group,
                   "endpoint_mode": ep.mode, "failure_mode": ep.failure_mode,
                   "approved_devices": pol.org.approved_devices, "internal_domains": pol.org.internal_domains,
                   "approved_destinations": pol.org.approved_destinations,
                   "sanctioned_cloud": pol.org.sanctioned_cloud,
                   "cde_device_patterns": [c[len("device:"):] for c in (pol.org.cde_locations or []) if c.startswith("device:")],
                   "ai_domains": merged_ai_domains(browser.get("ai_domains")),
                   "genai_hosts_version": GENAI_HOSTS_VERSION,
                   "sanctioned_ai_domains": browser.get("sanctioned_ai_domains", []),
                   "clipboard_image_ocr_enabled": bool(
                       ((pol.raw.get("endpoint") or {}).get("clipboard") or {}).get("image_ocr_enabled", False)),
                   "endpoint_ocr_enabled": bool((pol.raw.get("endpoint") or {}).get("ocr_enabled", False)),
                   "log_monitor_enabled": bool(((pol.raw.get("endpoint") or {}).get("log_monitor") or {}).get("enabled", False)),
                   "log_integrity_enabled": bool(
                       ((pol.raw.get("endpoint") or {}).get("log_monitor") or {}).get(
                           "integrity_enabled", ((pol.raw.get("endpoint") or {}).get("log_monitor") or {}).get("enabled", False))),
                   "log_monitor_paths": list(((pol.raw.get("endpoint") or {}).get("log_monitor") or {}).get("paths") or []),
                   "log_monitor_excludes": list(((pol.raw.get("endpoint") or {}).get("log_monitor") or {}).get("excludes") or []),
                   "browser_inspect_all_uploads": bool(browser.get("inspect_all_uploads", True)),
                   "screenshot_on_violation": bool(ep.screenshot_on_violation),
                   "shadow_copy_on_violation": bool(ep.shadow_copy_on_violation),
                   "screenshot_max_bytes": 512 * 1024,
                   "identifiers": idents, "rules": rules}
        p = b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        sig = self.key.sign(f"{POLICY_PREFIX}.{p}".encode())
        return {"bundle": f"{POLICY_PREFIX}.{p}.{b64u(sig)}", "serial": serial, "policy_version": version}

    def issue_override(self, user: str, minutes: int, reason: str, actor: str, host: str | None = None) -> dict:
        if len((reason or "").strip()) < 10:
            raise AgentError("reason / ticket required (at least 10 characters)")
        if not (5 <= int(minutes) <= 480) or "@" not in (user or "") and "\\" not in (user or ""):
            raise AgentError("user (UPN or DOMAIN\\user) and minutes 5-480 are required")
        exp = _now() + dt.timedelta(minutes=int(minutes))
        payload = {"v": 1, "user": user.lower(), "host": (host or "").upper() or None, "exp": int(exp.timestamp()),
                   "nonce": secrets.token_hex(8), "by": actor}
        p = b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        code = f"{OVERRIDE_PREFIX}.{p}.{b64u(self.key.sign(f'{OVERRIDE_PREFIX}.{p}'.encode()))}"
        self.store.audit(actor, "agent.override.issue", user, host=host, minutes=minutes, reason=reason,
                         expires_at=exp.isoformat(timespec="seconds"))
        return {"code": code, "user": user, "host": host, "expires_at": exp.isoformat(timespec="seconds")}



class AgentService(FleetMixin, ReleaseMixin):
    def __init__(self, store, data_dir: Path, production: bool = False, policy_service=None):
        self.store, self.db = store, store.db
        self._data_dir, self._production = data_dir, production
        self._key: Ed25519PrivateKey | None = None
        self.policy_service = policy_service
        from .agent_commands import AgentCommandService
        self.commands = AgentCommandService(store)
        self._tamper_seen: dict[tuple, list] = {}   # (agent, kind, detail) -> [window start, repeats since entry]
        self.pilot_lookup = None   # callable(device_group) -> pilot Policy | None (DlpService.pilot_policy_for)

    TAMPER_REPEAT_WINDOW = 3600

    def _audit_tamper(self, host: str, aid: str, kind: str, detail: str, **extra) -> None:
        """Audit a tamper event; identical repeats from the same agent within an hour are counted, not each written.
        Found on the dev laptop: an agent without its service reported 'protection_weakened' on every heartbeat, a
        new audit entry every 30 s. The first occurrence is written at once; the next entry after the window carries
        `repeats_since_last_entry`, so no occurrence is lost. agents.tamper_count still counts every one."""
        # word order does not matter ("a,b" == "b,a"): older agents list weakened protections in random order
        key, now = (aid, kind, " ".join(sorted(detail.replace(",", " ").split()))), _now().timestamp()
        seen = self._tamper_seen.get(key)
        if seen and now - seen[0] < self.TAMPER_REPEAT_WINDOW:
            seen[1] += 1
            return
        repeats = seen[1] if seen else 0
        self._tamper_seen[key] = [now, 0]
        if len(self._tamper_seen) > 10000:                # bounded memory: forget the oldest windows
            for k in sorted(self._tamper_seen, key=lambda k: self._tamper_seen[k][0])[:5000]:
                del self._tamper_seen[k]
        if repeats:
            extra["repeats_since_last_entry"] = repeats
        self.store.audit(f"agent:{host}", "agent.tamper", aid, kind=kind, detail=detail, **extra)

    @property
    def key(self) -> Ed25519PrivateKey:
        if self._key is None:
            self._key = load_signing_key(self._data_dir, self._production)
        return self._key

    # ------------------------------------------------------------------ agent -> server
    def heartbeat(self, b: dict, actor: str, device: dict | None = None) -> dict:
        aid = str(b.get("agent_id", ""))
        if device and device["agent_id"] != aid:
            raise AgentError("agent_id does not match the device credential")
        host = str(b.get("host", ""))[:128]
        if not (8 <= len(aid) <= 64) or not aid.replace("-", "").isalnum() or not host:
            raise AgentError("agent_id (8-64 chars, alphanumeric/-) and host are required")
        now = utcnow()
        prot = b.get("protection") if isinstance(b.get("protection"), dict) else {}
        demo_fleet_in = prot.get("demo_fleet")
        demo_fleet = None if demo_fleet_in is None else bool(demo_fleet_in)
        tamper = [t for t in (b.get("tamper") or []) if isinstance(t, dict)][:50]
        row = self.db.execute("SELECT agent_id, status, demo_fleet FROM agents WHERE agent_id = ?", (aid,))
        if row and row[0]["status"] == "retired":
            raise AgentError("agent is retired; reinstall to register again")
        fields = (host, str(b.get("os", ""))[:64], str(b.get("arch", ""))[:16], str(b.get("version", ""))[:32],
                  str(b.get("user", ""))[:128], now, json.dumps(prot)[:4000], int(b.get("queue_depth") or 0))
        if device and host.upper() != device["host"].upper():
            raise AgentError("host does not match the enrolled host")
        if row:
            if demo_fleet is not None:
                df = demo_fleet if self.db.dialect == "postgresql" else int(demo_fleet)
                self.db.execute(
                    "UPDATE agents SET host=?, os=?, arch=?, version=?, last_user=?, last_seen=?, "
                    "protection=?, queue_depth=?, demo_fleet=? WHERE agent_id=?",
                    fields + (df, aid),
                )
            else:
                self.db.execute(
                    "UPDATE agents SET host=?, os=?, arch=?, version=?, last_user=?, last_seen=?, "
                    "protection=?, queue_depth=? WHERE agent_id=?",
                    fields + (aid,),
                )
            ps = b.get("policy") if isinstance(b.get("policy"), dict) else None
            if ps:
                self.db.execute("UPDATE agents SET policy_serial=?, policy_version=?, policy_fetched_at=? "
                                "WHERE agent_id=?", (int(ps.get("serial") or 0), str(ps.get("version"))[:20],
                                                     str(ps.get("fetched_at") or "")[:40] or None, aid))
                serial, _ = self.policy_serial()
                if serial and int(ps.get("serial") or 0) >= serial:
                    self.store.close_gap(f"agent-policy:{aid}", "agent fetched current policy", "none needed")
            if isinstance(b.get("channels"), dict):
                self.db.execute("UPDATE agents SET channels=? WHERE agent_id=?", (json.dumps(b["channels"])[:2000], aid))
        else:
            df = bool(prot.get("demo_fleet")) if self.db.dialect == "postgresql" else (1 if prot.get("demo_fleet") else 0)
            self.db.execute(
                "INSERT INTO agents(host, os, arch, version, last_user, last_seen, protection, "
                "queue_depth, agent_id, first_seen, demo_fleet) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                fields + (aid, now, df),
            )
            self.store.audit(actor, "agent.register", aid, host=host, version=b.get("version"), arch=b.get("arch"))
        mode = str(b.get("run_mode") or "").strip()
        if mode in ("console", "installed-service"):
            self.db.execute("UPDATE agents SET run_mode=? WHERE agent_id=?", (mode, aid))
        for t in tamper:
            kind = str(t.get("kind", ""))
            kind = kind if kind in TAMPER_KINDS else "other"
            if kind in ("uninstall_authorized", "stop_authorized"):     # approvals: always their own entry
                self.store.audit(f"agent:{host}", "agent.tamper", aid, kind=kind, detail=str(t.get("detail", ""))[:500],
                                 at=str(t.get("at", ""))[:40], user=str(t.get("user", ""))[:128])
            else:
                self._audit_tamper(host, aid, kind, str(t.get("detail", ""))[:500],
                                   at=str(t.get("at", ""))[:40], user=str(t.get("user", ""))[:128])
            if kind not in ("uninstall_authorized", "stop_authorized"):
                self.db.execute("UPDATE agents SET tamper_count = tamper_count + 1, last_tamper = ? "
                                "WHERE agent_id = ?", (now, aid))
            if kind in ("uninstall_authorized", "stop_authorized"):
                self._mark_used(aid, str(t.get("request_id", "")))
        if isinstance(b.get("update"), dict):
            self.record_update_status(aid, b["update"])
        weak = [k for k in ("service_protected", "files_protected", "config_protected") if prot.get(k) is False]
        if weak:
            self._audit_tamper(host, aid, "protection_weakened", ",".join(weak))
        self.store.close_gap(f"agent:{aid}", "agent heartbeat resumed", "none needed" if not weak else "check host")
        from . import agent_silence

        agent_silence.close_episode(self.db, aid, reason="heartbeat resumed")
        cfg = self.config(device)
        row = self.db.execute("SELECT update_ring FROM agents WHERE agent_id = ?", (aid,))
        offer = self.update_for({"update_ring": row[0]["update_ring"] if row else "broad"})
        cfg["update_serial"] = offer["serial"] if offer else 0
        for ack in (b.get("command_acks") or [])[:20]:
            if not isinstance(ack, dict):
                continue
            try:
                self.commands.acknowledge(aid, int(ack.get("id")), str(ack.get("status", "")), ack.get("detail"))
            except (TypeError, ValueError):
                continue
        cfg["commands"] = self.commands.pending_for(aid)
        return cfg

    def queue_isolate(self, agent_id: str, actor: str, *, unisolate: bool = False, incident_id: str | None = None,
                      reason: str = "") -> dict:
        kind = "unisolate" if unisolate else "isolate"
        payload = {"reason": reason}
        if incident_id:
            payload["incident_id"] = incident_id
        return self.commands.queue(agent_id, kind, actor, payload, server_hosts=self._isolate_allow_hosts())

    @staticmethod
    def _isolate_allow_hosts() -> list[str]:
        import os
        from urllib.parse import urlparse
        out: list[str] = []
        for h in (os.environ.get("DLP_ISOLATE_ALLOW_HOSTS") or "").split(","):
            h = h.strip()
            if h:
                out.append(h)
        pub = os.environ.get("DLP_PUBLIC_URL") or os.environ.get("DLP_SERVER_URL") or ""
        if pub:
            p = urlparse(pub if "://" in pub else f"https://{pub}")
            if p.hostname:
                out.append(p.hostname)
        return list(dict.fromkeys(out))

    def config(self, agent: dict | None = None) -> dict:
        pol = self._policy_for(agent)[0] if self.policy_service else None
        ep = pol.channels[_endpoint()] if pol else None
        return {"endpoint_mode": ep.mode if ep else "monitor", "failure_mode": ep.failure_mode if ep else "fail_open",
                "approved_devices": [{k: d.get(k) for k in ("vid", "pid", "serial", "users")}
                                     for d in (pol.org.approved_devices if pol else [])],
                "heartbeat_seconds": HEARTBEAT_SECONDS, "max_content_bytes": 2_000_000,
                "screenshot_on_violation": bool(ep.screenshot_on_violation) if ep else False,
                "screenshot_max_bytes": 512 * 1024,
                "uninstall_public_key": public_key_b64(self.key), "server_time": utcnow(),
                "policy_version": getattr(pol, "version", None), "policy_serial": self.policy_serial()[0]}

    # ------------------------------------------------------------------ console
    def list(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM agents ORDER BY host LIMIT 5000")
        cutoff = (_now() - dt.timedelta(seconds=STALE_AFTER_SECONDS)).isoformat(timespec="seconds")
        serial, _ = self.policy_serial()
        activated_ago = _now().timestamp() - serial if serial else 0
        policy_gap_ids = {
            g["connector"][len("agent-policy:") :]
            for g in (self.db.execute(
                "SELECT connector FROM coverage_gaps WHERE resolved_at IS NULL AND connector LIKE ?",
                ("agent-policy:%",),
            ) or [])
        }
        out = []
        for r in rows:
            r = dict(r)
            r.pop("credential_hash", None)
            r["protection"] = _j(r["protection"]) or {}
            r["channels"] = _j(r.get("channels")) or {}
            r["stale"] = r["status"] == "active" and str(r["last_seen"]) < cutoff
            r["policy_current"] = bool(serial) and int(r.get("policy_serial") or 0) >= serial
            pilot = self.pilot_lookup(r.get("device_group")) if (self.pilot_lookup and r.get("device_group")) else None
            r["pilot_policy_version"] = pilot.version if pilot is not None else None
            stale_by_serial = (
                r["status"] == "active"
                and not r["policy_current"]
                and activated_ago > POLICY_STALE_MINUTES * 60
            )
            r["policy_stale"] = r["agent_id"] in policy_gap_ids or stale_by_serial
            r["pending_requests"] = [dict(x) for x in self.db.execute(
                "SELECT id, action, reason, requester, created_at, status, approver, expires_at FROM agent_requests "
                "WHERE agent_id = ? AND status IN ('pending','approved') ORDER BY created_at DESC", (r["agent_id"],))]
            rm = r.get("run_mode")
            if rm not in ("console", "installed-service"):
                r["run_mode"] = None
                r["run_mode_note"] = "not reported by this agent build"
            out.append(r)
        return out

    def check_stale(self) -> list[str]:
        """Open a coverage gap for each agent silent longer than STALE_AFTER_SECONDS (PCI DSS 10.7.2)."""
        from . import agent_silence

        now = _now()
        cutoff = (now - dt.timedelta(seconds=STALE_AFTER_SECONDS)).isoformat(timespec="seconds")
        serial, _ = self.policy_serial()
        with self.db.transaction():
            # Serialize a returning device's heartbeat against opening its gap.
            lock = " FOR UPDATE" if self.db.dialect == "postgresql" else ""
            stale = self.db.execute(
                "SELECT agent_id, host, last_seen FROM agents WHERE status='active' "
                "AND last_seen < ? ORDER BY host,agent_id" + lock,
                (cutoff,),
            )
            for row in stale or []:
                aid, host = row["agent_id"], row["host"]
                ep = agent_silence.episode_open(self.db, aid)
                if ep and agent_silence.review_expired(ep):
                    agent_silence.close_episode(self.db, aid, reason="accepted-risk review expired")
                    ep = None
                if ep is None:
                    ep = agent_silence.open_episode(
                        self.db, aid, host, silent_since=str(row["last_seen"]),
                    )
                if agent_silence.episode_blocks_controls(self.db, aid):
                    continue
                ts = utcnow()
                self.db.execute(
                    "INSERT INTO coverage_gaps(ts,connector,channel,detail) VALUES (?,?,?,?) "
                    "ON CONFLICT DO NOTHING",
                    (
                        ts,
                        f"agent:{aid}",
                        "endpoint",
                        f"endpoint agent on {host} silent since {row['last_seen']}",
                    ),
                )
                agent_silence.open_for_agent(self.db, aid, host)
            if serial and now.timestamp() - serial > POLICY_STALE_MINUTES * 60:
                self.db.execute("INSERT INTO coverage_gaps(ts,connector,channel,detail) "
                                "SELECT ?, 'agent-policy:' || agent_id, 'endpoint', 'agent on ' || host || "
                                "' still on policy serial ' || CAST(COALESCE(policy_serial,0) AS TEXT) || ? "
                                "FROM agents WHERE status='active' AND last_seen >= ? "
                                "AND COALESCE(policy_serial,0) < ? ON CONFLICT DO NOTHING",
                                (utcnow(), f" (current {serial})", cutoff, serial))
            if serial:
                self.db.execute("UPDATE coverage_gaps SET resolved_at=?, cause='agent fetched the current policy', "
                                "remediation='none needed' WHERE resolved_at IS NULL AND connector IN "
                                "(SELECT 'agent-policy:' || agent_id FROM agents WHERE policy_serial >= ?)",
                                (utcnow(), serial))
        return [a["host"] for a in stale] if stale else []

    def request(self, agent_id: str, action: str, reason: str, requester: str) -> dict:
        if action not in ACTIONS:
            raise AgentError(f"action must be one of {ACTIONS}")
        if len((reason or "").strip()) < 10:
            raise AgentError("give the business reason / change ticket (at least 10 characters)")
        if not self.db.execute("SELECT 1 FROM agents WHERE agent_id = ? AND status = 'active'", (agent_id,)):
            raise AgentError("no such active agent")
        rid = "AR-" + secrets.token_hex(6)
        self.db.execute("INSERT INTO agent_requests(id, agent_id, action, reason, requester, created_at) "
                        "VALUES (?,?,?,?,?,?)", (rid, agent_id, action, reason.strip()[:1000], requester, utcnow()))
        self.store.audit(requester, "agent.request", agent_id, request_id=rid, requested_action=action, reason=reason)
        return {"id": rid, "status": "pending"}

    def decide(self, rid: str, approver: str, approve: bool) -> dict:
        rows = self.db.execute("SELECT r.*, a.host FROM agent_requests r JOIN agents a ON a.agent_id = r.agent_id "
                               "WHERE r.id = ?", (rid,))
        if not rows:
            raise AgentError("no such request")
        r = rows[0]
        if r["status"] != "pending":
            raise AgentError(f"request is {r['status']}")
        if r["requester"] == approver:
            raise AgentError("two-person rule: the requester cannot approve their own request")
        if not approve:
            self.db.execute("UPDATE agent_requests SET status='rejected', approver=?, approved_at=? WHERE id=?",
                            (approver, utcnow(), rid))
            self.store.audit(approver, "agent.request.reject", r["agent_id"], request_id=rid)
            return {"id": rid, "status": "rejected"}
        exp = (_now() + dt.timedelta(minutes=CODE_MINUTES)).replace(microsecond=0)
        payload = {"v": 1, "req": rid, "agent_id": r["agent_id"], "host": r["host"].upper(), "action": r["action"],
                   "exp": int(exp.timestamp()), "nonce": secrets.token_hex(8), "by": approver}
        p = b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        sig = self.key.sign(f"{CODE_PREFIX}.{p}".encode())
        code = f"{CODE_PREFIX}.{p}.{b64u(sig)}"
        self.db.execute("UPDATE agent_requests SET status='approved', approver=?, approved_at=?, expires_at=? "
                        "WHERE id=?", (approver, utcnow(), exp.isoformat(), rid))
        # the code itself is never stored or logged: it is shown once to the approver
        self.store.audit(approver, "agent.request.approve", r["agent_id"], request_id=rid, requested_action=r["action"],
                         host=r["host"], expires_at=exp.isoformat())
        return {"id": rid, "status": "approved", "code": code, "expires_at": exp.isoformat(), "host": r["host"],
                "action": r["action"]}

    def _mark_used(self, agent_id: str, rid: str) -> None:
        self.db.execute("UPDATE agent_requests SET status='used' WHERE id = ? AND agent_id = ? AND status='approved'",
                        (rid, agent_id))
        if self.db.execute("SELECT 1 FROM agent_requests WHERE id = ? AND action = 'uninstall' AND status='used'",
                           (rid,)):
            self.db.execute("UPDATE agents SET status='retired' WHERE agent_id = ?", (agent_id,))
            self.store.close_gap(f"agent:{agent_id}", "agent uninstalled with approval " + rid, "retired")


def _endpoint():
    from .models import Channel
    return Channel.ENDPOINT


def count_heartbeat_stale(agents: list[dict]) -> int:
    """Agents with active status and last_seen older than STALE_AFTER_SECONDS."""
    return sum(1 for a in agents if a.get("status") == "active" and a.get("stale"))


def summarize(agents: list[dict]) -> dict[str, Any]:
    act = [a for a in agents if a["status"] == "active"]
    stale_n = count_heartbeat_stale(agents)
    return {"total": len(agents), "active": len(act), "stale": stale_n, "healthy": len(act) - stale_n,
            "policy_stale": sum(1 for a in act if a["policy_stale"]),
            "shared_token": sum(1 for a in act if a.get("auth_method") != "device_credential"),
            "tampered": sum(1 for a in act if a["tamper_count"]), "retired": len(agents) - len(act)}
