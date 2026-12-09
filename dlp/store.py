"""Incident store, policy version store and tamper-evident audit log.

Backed by PostgreSQL (primary) or SQLite (quick start) through dlp.db.Database.

Security properties
  * Evidence (raw matched values, device serials, subjects, paths) is
    encrypted at rest with Fernet (AES-128-CBC + HMAC-SHA256). Key from
    DLP_EVIDENCE_KEY or a local dev key file (0600). Production: KMS/HSM
    envelope encryption with key rotation (MultiFernet).
  * Only a *redacted* summary is stored in clear. Revealing evidence needs
    `evidence.reveal` + a reason and is audited.
  * Re-delivered events collapse onto one incident (UNIQUE dedup_key, atomic
    INSERT ... ON CONFLICT DO NOTHING) and are counted.
  * Retention per severity; purge runs in batches and crypto-shreds by delete.
  * Audit log is hash-chained, append-only (DB trigger), and appends are
    serialized with an advisory lock so multiple app instances keep one chain.

Scale notes: list endpoints use keyset pagination on `seq` (no OFFSET), and
filters map to the composite index (channel, severity, status, seq DESC).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .db import Database, IntegrityError
# Transfer outcome: whether the data actually reached the destination. Alerts alone never prove prevention.
#   completed            data reached the destination (monitor mode, allowed, or no enforcement point)
#   removed_after_write  data reached the destination, then the agent removed it (post-write quarantine)
#   blocked              stopped before the transfer completed (pre-submit browser interception)
#   allowed_override     user was warned/blocked and overrode with a justification - data was sent
#   not_verified         the enforcement point did not report back (gateway channels in this prototype)
OUTCOMES = ("completed", "removed_after_write", "blocked", "allowed_override", "not_verified")

import contextvars
import hmac as _hmac
import logging as _logging

# PCI DSS 10.2.2: every audit record carries the origination of the event (client IP / user agent). The web
# layer sets this per request; background jobs leave it empty. Records are also streamed to the `dlp.audit`
# logger (JSON on stdout) so a SIEM / central log store keeps a copy outside the application (10.3.3).
AUDIT_ORIGIN: contextvars.ContextVar[dict | None] = contextvars.ContextVar("dlp_audit_origin", default=None)
_audit_log = _logging.getLogger("dlp.audit")

from .detectors import BUILTIN, redact, truncate_pan

_SAD_TEXT = "[SAD not retained - PCI DSS 3.3.1]"
_PAN_RUN = __import__("re").compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def mask_pans(text: str) -> str:
    """Replace every Luhn-valid 13-19 digit run (any spacing/dashes) with BIN+last4 - used for stored content."""
    from .detectors import luhn_ok

    def sub(m):
        digits = "".join(c for c in m.group() if c.isdigit())
        return truncate_pan(digits) if luhn_ok(digits) else m.group()
    return _PAN_RUN.sub(sub, text)


def pci_scrub(text: str | None, pan_mode: str) -> str | None:
    """Remove SAD from free text (always) and reduce PANs to BIN+last4 (truncated mode) before storage."""
    if not text:
        return text
    for det in ("track_data", "card_verification", "pin_data"):
        for hit in BUILTIN[det](text):
            text = text.replace(hit, "[SAD REMOVED]")
    if pan_mode == "truncated":
        import re as _re
        for hit in BUILTIN["credit_card"](text):
            pat = r"[ -]?".join(_re.escape(c) for c in hit)
            text = _re.sub(pat, truncate_pan(hit), text)
    return text
from .models import Decision

STATUSES = ("open", "in_progress", "resolved", "false_positive", "accepted_risk")
# outcomes that mean the endpoint agent itself acted on the PC ("completed" alone does not: the data went through)
AGENT_APPLIED_OUTCOMES = {"removed_after_write", "blocked", "allowed_override"}
DEFAULT_RETENTION_DAYS = {"low": 90, "medium": 180, "high": 365, "critical": 730}
INCIDENT_COLS = ("seq, created_at, event_ts, channel, source, event_type, severity, user_id, destination, "
                 "desired_action, effective_action, mode, simulated, visibility, rules, summary, notes, "
                 "policy_version, status, assignee, resolution, duplicate_deliveries, retention_until, updated_at, resolved_at, "
                 "compliance, checklist, has_pan, has_sad, pan_shredded_at, outcome, outcome_detail, offline, "
                 "agent_policy_version")


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def load_key(data_dir: Path) -> bytes:
    """Development fallback only: production injects DLP_EVIDENCE_KEYS from a secret manager (see config.py)."""
    env = os.environ.get("DLP_EVIDENCE_KEYS") or os.environ.get("DLP_EVIDENCE_KEY")
    if env:
        return env.split(",")[0].strip().encode()
    data_dir.mkdir(parents=True, exist_ok=True)
    kf = data_dir / "evidence.key"
    if not kf.exists():
        kf.write_bytes(Fernet.generate_key())
        os.chmod(kf, 0o600)
    return kf.read_bytes().strip()


CLOSED_STATUSES = ("resolved", "false_positive", "accepted_risk")


def _sql_in(sql: str, args: list, col: str, val: str | list[str] | None) -> tuple[str, list]:
    """AND col = ? or AND col IN (...) from a comma-separated query string or a list."""
    if not val:
        return sql, args
    vals = [v.strip() for v in val.split(",") if v.strip()] if isinstance(val, str) else [v for v in val if v]
    if not vals:
        return sql, args
    if len(vals) == 1:
        return sql + f" AND {col} = ?", args + [vals[0]]
    return sql + f" AND {col} IN ({','.join('?' * len(vals))})", args + vals


def norm_ts(v: str | dt.datetime) -> str:
    """Normalize any ISO-8601 timestamp to UTC 'YYYY-MM-DDTHH:MM:SS+00:00'.

    Stored timestamps must share one format so that SQLite string comparison and day bucketing are
    correct (PostgreSQL compares TIMESTAMPTZ natively, but we normalize there too)."""
    t = v if isinstance(v, dt.datetime) else dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _encode_raw(raw: Any) -> Any:
    """JSON-safe form of a connector payload (email batches carry raw MIME bytes)."""
    if isinstance(raw, (bytes, bytearray)):
        return {"__b64__": __import__("base64").b64encode(bytes(raw)).decode()}
    if isinstance(raw, dict):
        return {k: _encode_raw(v) for k, v in raw.items()}
    if isinstance(raw, list):
        return [_encode_raw(v) for v in raw]
    return raw


def _decode_raw(v: Any) -> Any:
    if isinstance(v, dict):
        if set(v) == {"__b64__"}:
            return __import__("base64").b64decode(v["__b64__"])
        return {k: _decode_raw(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_decode_raw(x) for x in v]
    return v


def incident_id(seq: int) -> str:
    return f"INC-{int(seq):08d}"


def parse_incident_id(iid: str) -> int | None:
    try:
        return int(iid.upper().removeprefix("INC-"))
    except (ValueError, AttributeError):
        return None


def _j(v: Any) -> Any:
    return json.loads(v) if isinstance(v, str) else v


class Store:
    def __init__(self, db: Database, key: bytes | list[bytes], retention_days: dict[str, int] | None = None):
        """`key` may be a list: the first key encrypts, every key decrypts (zero-downtime key rotation)."""
        self.db = db
        keys = key if isinstance(key, list) else [key]
        self._evidence_keys = list(keys)
        self._fernet = MultiFernet([Fernet(k) for k in keys])
        # keyed cryptographic hash for PAN correlation (PCI DSS 3.5.1.1): HMAC-SHA256 with a key derived from
        # the primary evidence key, so a hash cannot be brute-forced without the secret
        self._pan_hmac_key = hashlib.sha256(b"dlp-pan-hmac-v1|" + keys[0]).digest()
        self.retention_days = {**DEFAULT_RETENTION_DAYS, **(retention_days or {})}
        self.on_audit = None   # optional callback(entry) after each audit write (SIEM forwarding)
        db.install_schema()

    def replica_evidence_keys(self) -> list[bytes]:
        """Keys for another Store instance on the same database (tests / multi-replica)."""
        return list(self._evidence_keys)

    def _json_param(self, v: Any) -> Any:
        # PostgreSQL columns are JSONB (driver sends JSON text, server types it); SQLite stores TEXT.
        return json.dumps(v, default=str)

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, action: str, target: str | None = None, **detail: Any) -> None:
        origin = AUDIT_ORIGIN.get()
        if origin and "origin" not in detail:
            detail["origin"] = origin
        dj = json.dumps(detail, sort_keys=True, default=str)
        with self.db.transaction():
            self.db.advisory_lock(Database.AUDIT_LOCK)
            row = self.db.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            prev = row[0]["hash"] if row else "0" * 64
            ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")
            h = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{target}|{dj}".encode()).hexdigest()
            self.db.execute("INSERT INTO audit_log(ts,actor,action,target,detail_json,prev_hash,hash) "
                            "VALUES (?,?,?,?,?,?,?)", (ts, actor, action, target, dj, prev, h))
        _audit_log.info("audit", extra={"fields": {"audit": {"ts": ts, "actor": actor, "action": action,
                                                              "target": target, "detail": json.loads(dj), "hash": h}}})
        if self.on_audit is not None:              # SIEM forwarding (dlp/notify.py); never breaks the audited action
            try:
                self.on_audit({"ts": ts, "actor": actor, "action": action, "target": target,
                               "detail": json.loads(dj), "hash": h})
            except Exception:  # noqa: BLE001
                _audit_log.warning("audit forwarding failed", exc_info=True)

    def audit_entries(self, limit: int = 200, before_seq: int | None = None, action: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM audit_log WHERE 1=1", []
        if before_seq:
            sql += " AND seq < ?"
            args.append(before_seq)
        if action:
            sql += " AND action = ?"
            args.append(action)
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(min(limit, 1000))
        return [{**r, "detail": json.loads(r["detail_json"])} for r in self.db.execute(sql, args)]

    def verify_audit_chain(self, batch: int = 5000) -> tuple[bool, int | None, int]:
        """Stream the whole chain in batches (works on very large logs). Returns (ok, bad_seq, checked)."""
        prev, last, checked = "0" * 64, 0, 0
        while True:
            rows = self.db.execute("SELECT * FROM audit_log WHERE seq > ? ORDER BY seq LIMIT ?", (last, batch))
            if not rows:
                return True, None, checked
            for r in rows:
                h = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['target']}|{r['detail_json']}"
                                   .encode()).hexdigest()
                if r["prev_hash"] != prev or r["hash"] != h:
                    return False, r["seq"], checked
                prev, last, checked = r["hash"], r["seq"], checked + 1

    # ------------------------------------------------------------------ incidents
    def record(self, d: Decision, enforcement_detail: str = "") -> tuple[str, bool]:
        """Persist an incident for a decision. Returns (incident_id, created). Idempotent per dedup key."""
        ev = d.event
        key = ev.dedup_key()
        # headline destination = first EXTERNAL one (e.g. a Bcc to a personal mailbox), else the first one
        ext = ev.attributes.get("external_destinations") or []
        dest = ext[0] if ext else ev.destination
        dests = ev.destinations[:20]
        if ev.device and ev.device.get("serial"):
            # device serials are evidence: show vid:pid:•••last4 in clear, keep the full id encrypted
            dev = ev.device
            dest = f"{dev.get('vid')}:{dev.get('pid')}:{redact(str(dev['serial']))}".lower()
            dests = [dest]
        pci = d.pci or {}
        pan_mode = pci.get("pan_evidence", "truncated")
        has_pan = any(f.data_class == "pan" for f in d.findings)
        has_sad = any(f.data_class == "sad" for f in d.findings)

        def shown(f):                  # display masking: Req 3.4.1 (never more than BIN + last 4; SAD never)
            if f.data_class == "sad":
                return ["[SAD]"] * min(len(f.samples), 5)
            return [redact(s) for s in f.samples[:5]]
        summary = {
            "findings": [{"detector": f.detector, "part": f.part, "count": f.count, "data_class": f.data_class,
                          "samples_redacted": shown(f)} for f in d.findings],
            "parts": [{"name": p.name, "size": p.size, "labels": p.labels, "inspectable": p.inspectable,
                       "reason": p.reason} for p in ev.parts[:100]],
            "destinations": dests, "host": ev.host, "groups": ev.groups,
            "device": {k: v for k, v in (ev.device or {}).items() if k not in ("serial", "id")} or None,
            "bytes_out": ev.bytes_out, "enforcement": enforcement_detail,
            "exceptions_applied": d.exceptions_applied,
            "attributes": {k: v for k, v in ev.attributes.items() if k in
                           ("url", "method", "category", "dst_port", "proto", "os", "recipient_count",
                            # endpoint agent / browser extension: user's justification and context
                            "justification", "app", "device_group", "offline", "offline_rules", "policy_stale",
                            "miss_reason", "missed_kind",
                            "qtype", "partially_inspected", "uninspectable_reason",
                            # cloud channel
                            "provider", "operation", "tenant", "share_scope", "bucket", "public", "file_count",
                            "change")},
        }
        samples: dict[str, list] = {}
        pan_tokens: list[dict] = []
        for f in d.findings:
            k = f"{f.detector}:{f.part}"
            if f.data_class == "sad":
                samples[k] = [_SAD_TEXT]                    # Req 3.3.1: never retained, not even encrypted
            elif f.data_class == "pan":
                toks = [{"truncated": truncate_pan(s), "hmac": self.pan_hash(s)} for s in f.samples]
                pan_tokens += toks
                samples[k] = list(f.samples) if pan_mode == "encrypted" else [t["truncated"] for t in toks]
            else:
                samples[k] = f.samples
        scrub = lambda t: pci_scrub(t, pan_mode)  # noqa: E731
        evidence = {"samples": samples, "pan_tokens": pan_tokens,
                    "pan_keys": [f"{f.detector}:{f.part}" for f in d.findings if f.data_class == "pan"],
                    "device_id": (ev.device or {}).get("id"), "device_serial": (ev.device or {}).get("serial"),
                    "native_id": ev.native_id, "subject": scrub(ev.attributes.get("subject")),
                    "dns_query": ev.attributes.get("query"), "src_path": scrub(ev.attributes.get("src_path")),
                    "url": scrub(ev.attributes.get("url"))}
        summary["attributes"] = {k: (scrub(v) if isinstance(v, str) else v) for k, v in summary["attributes"].items()}
        enc = self._fernet.encrypt(json.dumps(evidence).encode()).decode()
        sev = d.severity.value if d.severity else "low"
        now = utcnow()
        days = max(self.retention_days[sev], int(pci.get("min_incident_retention_days", 0)))   # Req 10.5.1
        retention = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat(timespec="seconds")
        checklist = [{"item": i, "done": False, "by": None, "at": None, "note": None} for i in d.checklist]
        rows = self.db.execute(
            "INSERT INTO incidents(dedup_key,created_at,event_ts,channel,source,event_type,severity,user_id,"
            "destination,desired_action,effective_action,mode,simulated,visibility,rules,summary,notes,"
            "evidence_enc,policy_version,retention_until,updated_at,compliance,checklist,has_pan,has_sad,"
            "pan_shredded_at,outcome,outcome_detail,offline,agent_policy_version) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT (dedup_key) DO NOTHING RETURNING seq",
            (key, now, norm_ts(ev.timestamp), ev.channel.value, ev.source, ev.event_type, sev, ev.user, dest,
             d.action.value, d.effective_action.value, d.mode, bool(d.simulated), ev.visibility.value,
             self._json_param(d.matched_rules), self._json_param(summary), self._json_param(d.notes),
             enc, d.policy_version, retention, now, json.dumps(d.compliance), json.dumps(checklist),
             has_pan, has_sad, now if (has_pan and pan_mode == "truncated") else None,
             *self._initial_outcome(ev, d)))
        if rows:
            seq = rows[0]["seq"]
            self._capture_content(seq, d, sev, has_pan, has_sad, pan_mode)
            self._capture_shadow_copy(seq, d, sev, has_sad, retention)
            self._capture_screenshot(seq, d, has_sad, retention)
            return incident_id(seq), True
        existing = self.db.execute("UPDATE incidents SET duplicate_deliveries = duplicate_deliveries + 1, "
                                   "updated_at = ? WHERE dedup_key = ? RETURNING seq", (now, key))
        return incident_id(existing[0]["seq"]), False

    @staticmethod
    def _row(r: dict) -> dict:
        d = dict(r)
        d["id"] = incident_id(d["seq"])
        d["user"] = d.pop("user_id", None)
        for k in ("rules", "summary", "notes"):
            d[k] = _j(d[k])
        for k in ("compliance", "checklist"):
            if k in d:
                d[k] = _j(d[k]) or []
        for k in ("has_pan", "has_sad", "offline"):
            if k in d:
                d[k] = bool(d[k])
        d["simulated"] = bool(d["simulated"])
        return d

    @staticmethod
    def _initial_outcome(ev, d) -> tuple:
        a = ev.attributes or {}
        out = a.get("outcome")
        if out not in OUTCOMES:
            if ev.channel.value == "endpoint" and ev.event_type == "file_copy":
                out = "completed"     # the agent sees the file only after it was written to the device
            else:
                out = "not_verified"  # gateway/API enforcement is simulated here; nothing confirms delivery
        detail = a.get("outcome_detail") or ("enforcement simulated - no enforcement point confirmed the result"
                                             if out == "not_verified" else None)
        return out, detail, bool(a.get("offline")), (str(a.get("agent_policy_version"))[:40]
                                                      if a.get("agent_policy_version") is not None else None)

    def set_outcome(self, iid: str, outcome: str, detail: str | None, actor: str,
                    justification: str | None = None) -> dict:
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {OUTCOMES}")
        seq = parse_incident_id(iid)
        if not self.db.execute("SELECT 1 FROM incidents WHERE seq = ?", (seq,)):
            raise ValueError("no such incident")
        self.db.execute("UPDATE incidents SET outcome = ?, outcome_detail = ?, updated_at = ? WHERE seq = ?",
                        (outcome, (detail or "")[:500] or None, utcnow(), seq))
        # F17 (USB on a physical PC): removable-media events are decided first and enforced afterwards, so the agent
        # reports what it did here. An action the agent applied is not "[SIMULATED] ... would apply" any more.
        cur = self.get(iid)
        summ = (cur or {}).get("summary") or {}
        summary_changed = False
        if justification and len(justification.strip()) >= 10:
            attrs = dict(summ.get("attributes") or {})
            attrs["justification"] = justification.strip()[:1000]
            summ["attributes"] = attrs
            summary_changed = True
        if cur and cur["source"] == "endpoint-agent" and cur["simulated"] and outcome in AGENT_APPLIED_OUTCOMES:
            summ["enforcement"] = f"applied on the endpoint by the agent: {outcome}" + (
                f" ({str(detail)[:200]})" if detail else "")
            self.db.execute("UPDATE incidents SET simulated = ?, summary = ? WHERE seq = ?",
                            (False, self._json_param(summ), seq))
            summary_changed = False
        elif summary_changed:
            self.db.execute("UPDATE incidents SET summary = ? WHERE seq = ?", (self._json_param(summ), seq))
        self.audit(actor, "incident.outcome", iid, outcome=outcome, detail=detail)
        return self.get(iid)

    def pan_hash(self, pan: str) -> str:
        """Keyed cryptographic hash of a PAN (PCI DSS 3.5.1.1) - correlates the same card across incidents."""
        digits = "".join(c for c in pan if c.isdigit())
        return _hmac.new(self._pan_hmac_key, digits.encode(), "sha256").hexdigest()

    def list_incidents(self, channels: list[str] | None = None, severity: str | None = None,
                       status: str | None = None, assignee: str | None = None, q: str | None = None,
                       allowed_channels: list[str] | None = None, before_seq: int | None = None,
                       limit: int = 50, outcome: str | None = None,
                       event_types: list[str] | None = None) -> dict:
        """Keyset-paginated listing. Returns {"items": [...], "next_cursor": seq|None}.

        severity, status and outcome accept a comma-separated list (queue chips).
        assignee=__unassigned__ is the open-queue filter for rows with no owner.
        """
        limit = max(1, min(int(limit), 500))
        sql, args = f"SELECT {INCIDENT_COLS} FROM incidents WHERE 1=1", []
        for col, vals in (("channel", channels), ("channel", allowed_channels)):
            if vals:
                sql += f" AND {col} IN ({','.join('?' * len(vals))})"
                args += list(vals)
        sql, args = _sql_in(sql, args, "severity", severity)
        sql, args = _sql_in(sql, args, "status", status)
        sql, args = _sql_in(sql, args, "outcome", outcome)
        if assignee == "__unassigned__":
            sql += " AND (assignee IS NULL OR assignee = '')"
        elif assignee:
            sql += " AND assignee = ?"
            args.append(assignee)
        if event_types:
            sql += f" AND event_type IN ({','.join('?' * len(event_types))})"
            args += list(event_types)
        if q:
            like = f"%{q.lower()}%"
            sql += (" AND (lower(user_id) LIKE ? OR lower(destination) LIKE ? "
                    "OR lower(CAST(rules AS TEXT)) LIKE ? OR lower(event_type) LIKE ?)")
            args += [like, like, like, like]
            sid = parse_incident_id(q)
            if sid:
                sql = sql[:-1] + " OR seq = ?)"
                args.append(sid)
        if before_seq:
            sql += " AND seq < ?"
            args.append(int(before_seq))
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(limit + 1)
        rows = [self._row(r) for r in self.db.execute(sql, args)]
        nxt = rows[limit - 1]["seq"] if len(rows) > limit else None
        return {"items": rows[:limit], "next_cursor": nxt}

    def get(self, iid: str) -> dict | None:
        seq = parse_incident_id(iid)
        if seq is None:
            return None
        rows = self.db.execute(f"SELECT {INCIDENT_COLS} FROM incidents WHERE seq = ?", (seq,))
        if not rows:
            return None
        d = self._row(rows[0])
        d["comments"] = self.db.execute("SELECT ts, author, body FROM comments WHERE incident_seq = ? ORDER BY id",
                                        (seq,))
        d["content"] = self.content_info(iid)
        return d

    def reveal(self, iid: str) -> dict | None:
        seq = parse_incident_id(iid)
        rows = self.db.execute("SELECT evidence_enc FROM incidents WHERE seq = ?", (seq,)) if seq else []
        if not rows or rows[0]["evidence_enc"] is None:
            return None
        try:
            return json.loads(self._fernet.decrypt(rows[0]["evidence_enc"].encode()))
        except InvalidToken:
            raise RuntimeError("evidence cannot be decrypted with the current key")

    # ------------------------------------------------------------------ full-content evidence (opt-in)
    _SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

    def _capture_content(self, seq: int, d: Decision, sev: str, has_pan: bool, has_sad: bool, pan_mode: str) -> None:
        fc = (d.evidence or {}).get("full_content") or {}
        if not fc.get("enabled"):
            return
        ev = d.event
        if fc.get("channels") and ev.channel.value not in fc["channels"]:
            return
        if self._SEV_RANK.get(sev, 0) < self._SEV_RANK.get(fc.get("min_severity", "high"), 2):
            return
        if has_sad:
            return                                   # PCI DSS 3.3.1: SAD is never retained, so neither is the text
        limit, used, parts, truncated = int(fc.get("max_bytes", 1_000_000)), 0, [], False
        for p in ev.parts:
            if not p.text:
                continue
            text = mask_pans(p.text) if pan_mode == "truncated" else p.text
            room = limit - used
            if room <= 0:
                truncated = True
                break
            if len(text.encode()) > room:
                text, truncated = text.encode()[:room].decode("utf-8", "ignore"), True
            used += len(text.encode())
            parts.append({"name": p.name, "text": text})
        if not parts:
            return
        now = dt.datetime.now(dt.timezone.utc)
        exp = (now + dt.timedelta(days=int(fc.get("days", 30)))).isoformat(timespec="seconds")
        enc = self._fernet.encrypt(json.dumps(parts).encode()).decode()
        self.db.execute("INSERT INTO incident_content(incident_seq, content_enc, bytes, truncated, created_at, expires_at) "
                        "VALUES (?,?,?,?,?,?)", (seq, enc, used, truncated, now.isoformat(timespec="seconds"), exp))

    def content_info(self, iid: str) -> dict | None:
        seq = parse_incident_id(iid)
        r = self.db.execute("SELECT bytes, truncated, created_at, expires_at FROM incident_content WHERE incident_seq = ? "
                            "AND expires_at > ?", (seq, utcnow())) if seq else []
        return {**r[0], "truncated": bool(r[0]["truncated"])} if r else None

    def read_content(self, iid: str) -> list[dict] | None:
        seq = parse_incident_id(iid)
        r = self.db.execute("SELECT content_enc FROM incident_content WHERE incident_seq = ? AND expires_at > ?",
                            (seq, utcnow())) if seq else []
        if not r:
            return None
        try:
            return json.loads(self._fernet.decrypt(r[0]["content_enc"].encode()))
        except InvalidToken:
            return None

    def _capture_shadow_copy(self, seq: int, d: Decision, sev: str, has_sad: bool, retention_until: str) -> None:
        cs = getattr(d, "channel_settings", None)
        if not cs or not getattr(cs, "shadow_copy_on_violation", False):
            return
        if has_sad:
            return
        ev = d.event
        parts, used, limit = [], 0, 500_000
        for p in ev.parts:
            if not p.text:
                continue
            text = p.text
            room = limit - used
            if room <= 0:
                break
            if len(text.encode()) > room:
                text = text.encode()[:room].decode("utf-8", "ignore")
            used += len(text.encode())
            parts.append({"name": p.name, "text": text})
        if not parts:
            return
        now = dt.datetime.now(dt.timezone.utc)
        enc = self._fernet.encrypt(json.dumps(parts).encode()).decode()
        self.db.execute(
            "INSERT INTO incident_shadow_copies(incident_seq, content_enc, bytes, created_at, expires_at) "
            "VALUES (?,?,?,?,?)",
            (seq, enc, used, now.isoformat(timespec="seconds"), retention_until),
        )

    def search_shadow_copies(self, q: str, *, channels: list[str] | None, limit: int = 50) -> list[dict]:
        needle = (q or "").strip().casefold()
        if not needle or len(needle) < 2:
            return []
        wh, args = "", []
        if channels:
            wh = f" AND i.channel IN ({','.join('?' * len(channels))})"
            args = list(channels)
        rows = self.db.execute(
            f"SELECT i.seq, i.channel, i.user_id, i.event_ts, s.content_enc FROM incident_shadow_copies s "
            f"JOIN incidents i ON i.seq = s.incident_seq WHERE s.expires_at > ?{wh} ORDER BY i.seq DESC LIMIT 500",
            [utcnow()] + args,
        )
        out: list[dict] = []
        for r in rows:
            try:
                parts = json.loads(self._fernet.decrypt(r["content_enc"].encode()))
            except InvalidToken:
                continue
            blob = " ".join(p.get("text") or "" for p in parts).casefold()
            if needle not in blob:
                continue
            idx = blob.find(needle)
            snippet = blob[max(0, idx - 40): idx + len(needle) + 40]
            snip = redact(snippet)
            out.append({
                "incident_id": incident_id(r["seq"]),
                "channel": r["channel"],
                "user": r["user_id"],
                "event_ts": r["event_ts"],
                "snippet": snip,
                "excerpt": snip,
            })
            if len(out) >= limit:
                break
        return out

    def reveal_shadow_copy(self, iid: str) -> list[dict] | None:
        seq = parse_incident_id(iid)
        r = self.db.execute(
            "SELECT content_enc FROM incident_shadow_copies WHERE incident_seq = ? AND expires_at > ?",
            (seq, utcnow()),
        ) if seq else []
        if not r:
            return None
        try:
            return json.loads(self._fernet.decrypt(r[0]["content_enc"].encode()))
        except InvalidToken:
            return None

    _SCREENSHOT_MAX = 512 * 1024

    def _capture_screenshot(self, seq: int, d: Decision, has_sad: bool, retention_until: str) -> None:
        cs = getattr(d, "channel_settings", None)
        if not cs or not getattr(cs, "screenshot_on_violation", False):
            return
        if has_sad:
            return
        b64 = (d.event.attributes or {}).get("screenshot_b64")
        if not b64 or d.event.event_type != "violation_screenshot":
            return
        import base64
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception:  # noqa: BLE001
            return
        if len(data) > self._SCREENSHOT_MAX:
            data = data[: self._SCREENSHOT_MAX]
        mime = (d.event.attributes or {}).get("mime") or "image/png"
        now = dt.datetime.now(dt.timezone.utc)
        payload = json.dumps({"mime": mime, "b64": base64.b64encode(data).decode()}).encode()
        enc = self._fernet.encrypt(payload).decode()
        self.db.execute(
            "INSERT INTO incident_screenshots(incident_seq, image_enc, bytes, mime, created_at, expires_at) "
            "VALUES (?,?,?,?,?,?)",
            (seq, enc, len(data), mime, now.isoformat(timespec="seconds"), retention_until),
        )

    def screenshot_info(self, iid: str) -> dict | None:
        seq = parse_incident_id(iid)
        r = self.db.execute(
            "SELECT bytes, mime, created_at, expires_at FROM incident_screenshots WHERE incident_seq = ? AND expires_at > ?",
            (seq, utcnow()),
        ) if seq else []
        return dict(r[0]) if r else None

    def reveal_screenshot(self, iid: str) -> dict | None:
        seq = parse_incident_id(iid)
        r = self.db.execute(
            "SELECT image_enc FROM incident_screenshots WHERE incident_seq = ? AND expires_at > ?",
            (seq, utcnow()),
        ) if seq else []
        if not r:
            return None
        try:
            return json.loads(self._fernet.decrypt(r[0]["image_enc"].encode()))
        except InvalidToken:
            return None

    def purge_expired_screenshots(self, now: dt.datetime | None = None) -> int:
        now_s = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
        n = self.db.execute("SELECT COUNT(*) AS n FROM incident_screenshots WHERE expires_at <= ?", (now_s,))[0]["n"]
        if n:
            self.db.execute("DELETE FROM incident_screenshots WHERE expires_at <= ?", (now_s,))
            self.audit("system", "evidence.screenshot_expired", None, rows=n)
        return n

    def purge_expired_shadow_copies(self, now: dt.datetime | None = None) -> int:
        now_s = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
        n = self.db.execute("SELECT COUNT(*) AS n FROM incident_shadow_copies WHERE expires_at <= ?", (now_s,))[0]["n"]
        if n:
            self.db.execute("DELETE FROM incident_shadow_copies WHERE expires_at <= ?", (now_s,))
            self.audit("system", "evidence.shadow_expired", None, rows=n)
        return n

    def purge_expired_content(self, now: dt.datetime | None = None) -> int:
        now_s = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
        n = self.db.execute("SELECT COUNT(*) AS n FROM incident_content WHERE expires_at <= ?", (now_s,))[0]["n"]
        if n:
            self.db.execute("DELETE FROM incident_content WHERE expires_at <= ?", (now_s,))
            self.audit("system", "evidence.content_expired", None, rows=n)
        return n

    def raw_evidence_column(self, iid: str) -> str | None:
        """Test helper: the ciphertext exactly as stored."""
        rows = self.db.execute("SELECT evidence_enc FROM incidents WHERE seq = ?", (parse_incident_id(iid),))
        return rows[0]["evidence_enc"] if rows else None

    def update(self, iid: str, *, status: str | None = None, assignee: str | None = None,
               resolution: str | None = None) -> None:
        sets, args = [], []
        if status is not None:
            if status not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}")
            if status in ("resolved", "accepted_risk"):
                rows = self.db.execute("SELECT checklist FROM incidents WHERE seq = ?", (parse_incident_id(iid),))
                todo = [c["item"] for c in (_j(rows[0]["checklist"]) or []) if not c["done"]] if rows else []
                if todo:
                    # PCI DSS 12.10.7: the documented response steps must be performed before closure
                    raise ValueError(f"complete the response checklist first ({len(todo)} open): {todo[0]}")
            sets.append("status = ?")
            args.append(status)
            # resolved_at drives time-to-resolve reporting; reopening clears it
            sets.append("resolved_at = ?")
            args.append(utcnow() if status in CLOSED_STATUSES else None)
        if assignee is not None:
            sets.append("assignee = ?")
            args.append(assignee or None)
        if resolution is not None:
            sets.append("resolution = ?")
            args.append(resolution)
        if not sets:
            return
        sets.append("updated_at = ?")
        args += [utcnow(), parse_incident_id(iid)]
        self.db.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE seq = ?", args)

    def set_checklist(self, iid: str, index: int, done: bool, note: str | None, actor: str) -> list[dict]:
        seq = parse_incident_id(iid)
        rows = self.db.execute("SELECT checklist FROM incidents WHERE seq = ?", (seq,))
        if not rows:
            raise ValueError("no such incident")
        items = _j(rows[0]["checklist"]) or []
        if not 0 <= int(index) < len(items):
            raise ValueError("no such checklist item")
        if done and not (note or "").strip():
            raise ValueError("record what was done (note) when completing a response step")
        items[int(index)].update(done=bool(done), by=actor if done else None, at=utcnow() if done else None,
                                 note=(note or "").strip()[:2000] or None)
        self.db.execute("UPDATE incidents SET checklist = ?, updated_at = ? WHERE seq = ?",
                        (json.dumps(items), utcnow(), seq))
        self.audit(actor, "incident.checklist", iid, item=items[int(index)]["item"], done=bool(done), note=note)
        return items

    def shred_pan_evidence(self, days: int, now: dt.datetime | None = None, batch: int = 500) -> int:
        """PCI DSS 3.2.1 / 3.5.1: in `encrypted` evidence mode, full PANs are kept only `days` days, then the
        evidence is re-encrypted with PANs replaced by BIN+last4 and the keyed hash (crypto-shredding)."""
        cutoff = ((now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=days)).isoformat(timespec="seconds")
        done = 0
        while True:
            rows = self.db.execute("SELECT seq, evidence_enc FROM incidents WHERE has_pan = ? AND pan_shredded_at IS NULL "
                                   "AND created_at <= ? ORDER BY seq LIMIT ?", (True, cutoff, batch))
            if not rows:
                return done
            for r in rows:
                if r["evidence_enc"]:
                    ev = json.loads(self._fernet.decrypt(r["evidence_enc"].encode()))
                    for k in ev.get("pan_keys", []):
                        ev["samples"][k] = [truncate_pan(s) for s in ev["samples"].get(k, [])]
                    for f in ("subject", "src_path", "url"):
                        ev[f] = pci_scrub(ev.get(f), "truncated")
                    enc = self._fernet.encrypt(json.dumps(ev).encode()).decode()
                else:
                    enc = None
                self.db.execute("UPDATE incidents SET evidence_enc = ?, pan_shredded_at = ? WHERE seq = ?",
                                (enc, utcnow(), r["seq"]))
                done += 1

    def record_exception_hits(self, ev, suppressed: list[dict]) -> None:
        """Record that an approved exception suppressed a rule for this transfer (idempotent per event)."""
        key = ev.dedup_key()
        ext = ev.attributes.get("external_destinations") or []
        dest = ext[0] if ext else ev.destination
        if ev.device and ev.device.get("serial"):
            dest = f"{ev.device.get('vid')}:{ev.device.get('pid')}:{redact(str(ev.device['serial']))}".lower()
        for s in suppressed:
            try:
                self.db.execute("INSERT INTO exception_hits(dedup_key, exception_id, rule_id, channel, user_id, "
                                "destination, event_ts, created_at) VALUES (?,?,?,?,?,?,?,?)",
                                (key, s["exception"], s["rule"], ev.channel.value, ev.user, dest,
                                 norm_ts(ev.timestamp), utcnow()))
            except IntegrityError:
                pass   # duplicate delivery of the same event

    def comment(self, iid: str, author: str, body: str) -> None:
        self.db.execute("INSERT INTO comments(incident_seq, ts, author, body) VALUES (?,?,?,?)",
                        (parse_incident_id(iid), utcnow(), author, body))

    def purge_expired(self, now: dt.datetime | None = None, batch: int = 1000) -> list[str]:
        now_s = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
        purged: list[str] = []
        while True:
            rows = self.db.execute("SELECT seq FROM incidents WHERE retention_until <= ? ORDER BY seq LIMIT ?",
                                   (now_s, batch))
            if not rows:
                return purged
            seqs = [r["seq"] for r in rows]
            ph = ",".join("?" * len(seqs))
            with self.db.transaction():
                self.db.execute(f"DELETE FROM comments WHERE incident_seq IN ({ph})", seqs)
                self.db.execute(f"DELETE FROM incident_content WHERE incident_seq IN ({ph})", seqs)
                self.db.execute(f"DELETE FROM incidents WHERE seq IN ({ph})", seqs)
            purged += [incident_id(s) for s in seqs]

    def stats(self, allowed_channels: list[str] | None = None) -> dict:
        sql, args = "SELECT channel, severity, status, COUNT(*) AS n FROM incidents", []
        if allowed_channels:
            sql += f" WHERE channel IN ({','.join('?' * len(allowed_channels))})"
            args = list(allowed_channels)
        sql += " GROUP BY channel, severity, status"
        return {"rows": [{**r, "n": int(r["n"])} for r in self.db.execute(sql, args)],
                "queue": self.open_queue(allowed_channels)}

    def open_queue(self, allowed_channels: list[str] | None = None) -> dict:
        """Counts for the incident workbench queues (open + in_progress only)."""
        where, args = "", []
        if allowed_channels:
            where = f" AND channel IN ({','.join('?' * len(allowed_channels))})"
            args = list(allowed_channels)
        rows = self.db.execute(
            "SELECT status, severity, assignee FROM incidents WHERE status IN ('open','in_progress')" + where,
            args)
        q = {"open": 0, "in_progress": 0, "unassigned": 0, "high_critical": 0}
        for r in rows:
            st = r["status"]
            if st in q:
                q[st] += 1
            if not (r.get("assignee") or "").strip():
                q["unassigned"] += 1
            if r["severity"] in ("high", "critical"):
                q["high_critical"] += 1
        q["active"] = q["open"] + q["in_progress"]
        return q

    def overview(self, allowed_channels: list[str] | None = None, days: int = 14) -> dict:
        """Home-page numbers: new incidents per day (by detection time), open by severity, top rules among open
        incidents, the latest incidents. Channel-scoped like every incident query."""
        where, args = "", []
        if allowed_channels:
            where = f" AND channel IN ({','.join('?' * len(allowed_channels))})"
            args = list(allowed_channels)
        now = dt.datetime.now(dt.timezone.utc)
        start = (now - dt.timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
        rows = self.db.execute(
            f"SELECT created_at, severity, status, rules, outcome FROM incidents WHERE created_at >= ?{where}",
            [start.isoformat(timespec="seconds")] + args)
        per_day = {(start + dt.timedelta(days=i)).date().isoformat(): 0 for i in range(days)}
        last24 = 0
        # Happened on the PC vs would-have if a gateway existed. Do not mix these.
        pc_keys = ("blocked", "removed_after_write", "completed")
        on_pc = {k: 0 for k in pc_keys}
        on_pc_24h = 0
        allowed_override = 0
        gateway = 0
        gateway_24h = 0
        cutoff24 = (now - dt.timedelta(hours=24)).isoformat(timespec="seconds")
        for r in rows:
            day = norm_ts(r["created_at"])[:10]
            if day in per_day:
                per_day[day] += 1
            recent = norm_ts(r["created_at"]) >= cutoff24
            if recent:
                last24 += 1
            oc = r.get("outcome") or "not_verified"
            if oc in on_pc:
                on_pc[oc] += 1
                if recent:
                    on_pc_24h += 1
            elif oc == "allowed_override":
                allowed_override += 1
                if recent:
                    on_pc_24h += 1
            elif oc == "not_verified":
                gateway += 1
                if recent:
                    gateway_24h += 1
        open_rows = self.db.execute("SELECT severity, rules FROM incidents WHERE status IN ('open','in_progress')"
                                    + where, args)
        sev = {s: 0 for s in ("critical", "high", "medium", "low")}
        rules: dict[str, dict] = {}
        for r in open_rows:
            sev[r["severity"]] = sev.get(r["severity"], 0) + 1
            for m in _j(r["rules"]) or []:
                x = rules.setdefault(m.get("id"), {"id": m.get("id"), "name": m.get("name"), "open": 0})
                x["open"] += 1
        latest = self.list_incidents(None, None, None, None, None, allowed_channels, None, 8)["items"]
        pc_total = sum(on_pc.values())
        return {"days": [{"day": d, "n": n} for d, n in per_day.items()], "new_24h": last24,
                "open_by_severity": sev, "open_total": sum(sev.values()),
                "queue": self.open_queue(allowed_channels),
                "top_rules": sorted(rules.values(), key=lambda x: -x["open"])[:5], "latest": latest,
                "happened_on_pc": {"total": pc_total, "last_24h": on_pc_24h, "by_outcome": on_pc,
                                   "allowed_override": allowed_override,
                                   "note": "blocked, removed_after_write and completed were applied on the PC. "
                                           "allowed_override is also a PC action (user or IT kept the data)."},
                "would_have_if_gateway": {"total": gateway, "last_24h": gateway_24h,
                                          "note": "outcome not_verified: network, email and cloud have no "
                                                  "enforcement point in this prototype, so this is what would "
                                                  "have happened if a gateway existed. Not mixed with PC counts."}}

    # ------------------------------------------------------------------ policy versions
    def add_policy_version(self, yaml_text: str, author: str, comment: str, status: str = "draft",
                           parent: int | None = None) -> int:
        with self.db.transaction():
            self.db.advisory_lock(Database.POLICY_LOCK)
            n = (self.db.execute("SELECT MAX(version) AS m FROM policy_versions")[0]["m"] or 0) + 1
            self.db.execute("INSERT INTO policy_versions(version,yaml,status,author,created_at,comment,"
                            "parent_version) VALUES (?,?,?,?,?,?,?)",
                            (n, yaml_text, status, author, utcnow(), comment, parent))
            return n

    def policy_versions(self) -> list[dict]:
        rows = self.db.execute("SELECT version,status,author,created_at,comment,approved_by,activated_at,"
                               "parent_version,pilot_groups,pilot_by,pilot_at,pilot_ended_at "
                               "FROM policy_versions ORDER BY version DESC")
        for r in rows:
            r["pilot_groups"] = _j(r["pilot_groups"]) if r.get("pilot_groups") else None
        return rows

    # pilot policies: a draft that applies only to named endpoint device groups
    def pilot_policies(self) -> list[dict]:
        rows = self.db.execute("SELECT version, yaml, pilot_groups, pilot_by, pilot_at FROM policy_versions "
                               "WHERE status = 'draft' AND pilot_groups IS NOT NULL ORDER BY version")
        for r in rows:
            r["pilot_groups"] = _j(r["pilot_groups"]) or []
        return rows

    def set_pilot(self, v: int, groups: list[str] | None, actor: str) -> None:
        with self.db.transaction():
            self.db.advisory_lock(Database.POLICY_LOCK)
            if groups:
                self.db.execute("UPDATE policy_versions SET pilot_groups = ?, pilot_by = ?, pilot_at = ?, "
                                "pilot_ended_at = NULL WHERE version = ?",
                                (json.dumps(sorted(groups)), actor, utcnow(), int(v)))
            else:
                self.db.execute("UPDATE policy_versions SET pilot_groups = NULL, pilot_ended_at = ? WHERE version = ?",
                                (utcnow(), int(v)))

    def policy_epoch(self) -> str | None:
        """Latest change to what any agent should run (activation, pilot start or end): the bundle serial source,
        so a group's bundle changes are always seen as newer (agents refuse older serials)."""
        rows = self.db.execute("SELECT MAX(activated_at) AS a, MAX(pilot_at) AS p, MAX(pilot_ended_at) AS e "
                               "FROM policy_versions")
        vals = [norm_ts(x) for x in (rows[0]["a"], rows[0]["p"], rows[0]["e"]) if x] if rows else []
        return max(vals) if vals else None          # normalized UTC ISO strings sort chronologically

    def policy_version(self, v: int) -> dict | None:
        rows = self.db.execute("SELECT * FROM policy_versions WHERE version = ?", (int(v),))
        return rows[0] if rows else None

    def active_policy(self) -> dict | None:
        rows = self.db.execute("SELECT * FROM policy_versions WHERE status = 'active'")
        return rows[0] if rows else None

    def activate_policy(self, v: int, approver: str) -> None:
        with self.db.transaction():
            self.db.advisory_lock(Database.POLICY_LOCK)
            self.db.execute("UPDATE policy_versions SET status = 'retired' WHERE status = 'active'")
            self.db.execute("UPDATE policy_versions SET status = 'active', approved_by = ?, activated_at = ? "
                            "WHERE version = ?", (approver, utcnow(), int(v)))

    def add_test_run(self, v: int, actor: str, results: dict) -> None:
        self.db.execute("INSERT INTO policy_tests(version, ran_at, actor, results) VALUES (?,?,?,?)",
                        (int(v), utcnow(), actor, self._json_param(results)))

    def latest_test(self, v: int) -> dict | None:
        rows = self.db.execute("SELECT * FROM policy_tests WHERE version = ? ORDER BY id DESC LIMIT 1", (int(v),))
        if not rows:
            return None
        return {**rows[0], "results": _j(rows[0]["results"])}

    def rotate_evidence(self, batch: int = 500) -> int:
        """Re-encrypt all evidence under the current primary key (run after adding a new key first)."""
        done, last = 0, 0
        while True:
            rows = self.db.execute("SELECT seq, evidence_enc FROM incidents WHERE seq > ? AND evidence_enc IS NOT NULL "
                                   "ORDER BY seq LIMIT ?", (last, batch))
            if not rows:
                break
            for r in rows:
                new = self._fernet.rotate(r["evidence_enc"].encode()).decode()
                self.db.execute("UPDATE incidents SET evidence_enc = ? WHERE seq = ?", (new, r["seq"]))
                done += 1
            last = rows[-1]["seq"]
            if len(rows) < batch:
                break
        for r in self.db.execute("SELECT incident_seq, content_enc FROM incident_content"):
            self.db.execute("UPDATE incident_content SET content_enc = ? WHERE incident_seq = ?",
                            (self._fernet.rotate(r["content_enc"].encode()).decode(), r["incident_seq"]))
            done += 1
        return done

    # ------------------------------------------------------------------ durable ingest buffer (outages)
    def buffer_put(self, channel: str, connector: str, raw: Any, n_events: int) -> None:
        payload = json.dumps(_encode_raw(raw)).encode()
        self.db.execute("INSERT INTO ingest_buffer(channel, connector, created_at, n_events, payload_enc) "
                        "VALUES (?,?,?,?,?)", (channel, connector, utcnow(), n_events,
                                               self._fernet.encrypt(payload).decode()))

    def buffer_claim(self, channel: str, worker: str, limit: int = 100, stale_after_s: int = 600) -> list[dict]:
        """Atomically claim buffered batches (unclaimed or stale claims). Safe across replicas."""
        stale = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=stale_after_s)).isoformat(timespec="seconds")
        lock = " FOR UPDATE SKIP LOCKED" if self.db.dialect == "postgresql" else ""
        rows = self.db.execute(
            "UPDATE ingest_buffer SET claimed_by = ?, claimed_at = ? WHERE id IN ("
            "SELECT id FROM ingest_buffer WHERE channel = ? AND (claimed_by IS NULL OR claimed_at < ?) "
            f"ORDER BY id LIMIT ?{lock}) RETURNING id, payload_enc, n_events",
            (worker, utcnow(), channel, stale, limit))
        return [{"id": r["id"], "n_events": r["n_events"],
                 "raw": _decode_raw(json.loads(self._fernet.decrypt(r["payload_enc"].encode())))}
                for r in sorted(rows, key=lambda r: r["id"])]

    def buffer_done(self, ids: list[int]) -> None:
        if ids:
            self.db.execute(f"DELETE FROM ingest_buffer WHERE id IN ({','.join('?' * len(ids))})", ids)

    def buffer_depth(self) -> dict[str, int]:
        return {r["channel"]: int(r["n"]) for r in
                self.db.execute("SELECT channel, COUNT(*) AS n FROM ingest_buffer GROUP BY channel")}

    # ------------------------------------------------------------------ connector state (shared by replicas)
    def set_connector_state(self, connector: str, channel: str, available: bool, reason: str, actor: str) -> None:
        if self.db.execute("UPDATE connector_state SET available = ?, reason = ?, updated_by = ?, updated_at = ? "
                           "WHERE connector = ? RETURNING connector", (available, reason, actor, utcnow(), connector)):
            return
        try:
            self.db.execute("INSERT INTO connector_state(connector, channel, available, reason, updated_by, updated_at) "
                            "VALUES (?,?,?,?,?,?)", (connector, channel, available, reason, actor, utcnow()))
        except IntegrityError:      # another replica inserted first
            self.set_connector_state(connector, channel, available, reason, actor)

    def connector_state(self, connector: str) -> dict | None:
        rows = self.db.execute("SELECT * FROM connector_state WHERE connector = ?", (connector,))
        return {**rows[0], "available": bool(rows[0]["available"])} if rows else None

    # ------------------------------------------------------------------ coverage gaps
    def open_gap(self, connector: str, channel: str, detail: str) -> None:
        try:
            self.db.execute("INSERT INTO coverage_gaps(ts, connector, channel, detail) VALUES (?,?,?,?)",
                            (utcnow(), connector, channel, detail))
        except IntegrityError:
            pass   # one open gap per connector (partial unique index)

    def buffer_into_gap(self, connector: str, n: int) -> None:
        self.db.execute("UPDATE coverage_gaps SET buffered_events = buffered_events + ? "
                        "WHERE connector = ? AND resolved_at IS NULL", (n, connector))

    def close_gap(self, connector: str, cause: str | None = None, remediation: str | None = None) -> None:
        self.db.execute("UPDATE coverage_gaps SET resolved_at = ?, cause = ?, remediation = ? "
                        "WHERE connector = ? AND resolved_at IS NULL", (utcnow(), cause, remediation, connector))

    def gaps(self) -> list[dict]:
        return self.db.execute("SELECT * FROM coverage_gaps ORDER BY id DESC LIMIT 100")

    # ------------------------------------------------------------------ custom rules
    def list_custom_rules(self) -> list[dict]:
        return self.db.execute("SELECT * FROM custom_rules ORDER BY id")

    def get_custom_rule(self, rid: str) -> dict | None:
        rows = self.db.execute("SELECT * FROM custom_rules WHERE id = ?", (rid,))
        return rows[0] if rows else None

    def upsert_custom_rule(self, rule: dict, actor: str) -> None:
        with self.db.transaction():
            self.db.execute(
                """INSERT INTO custom_rules(id,name,enabled,rule_type,severity,action,channels_json,spec_json,
                   scope_json,compliance_json,min_matches,updated_at,updated_by)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET name=excluded.name, enabled=excluded.enabled,
                   rule_type=excluded.rule_type, severity=excluded.severity, action=excluded.action,
                   channels_json=excluded.channels_json, spec_json=excluded.spec_json, scope_json=excluded.scope_json,
                   compliance_json=excluded.compliance_json, min_matches=excluded.min_matches,
                   updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                (rule["id"], rule["name"], bool(rule.get("enabled", True)), rule["rule_type"], rule["severity"],
                 rule["action"], json.dumps(rule["channels"]), json.dumps(rule["spec"]),
                 json.dumps(rule.get("scope") or {}), json.dumps(rule.get("compliance") or []),
                 int(rule.get("min_matches", 1)), utcnow(), actor))

    def delete_custom_rule(self, rid: str) -> bool:
        existed = self.get_custom_rule(rid)
        if not existed:
            return False
        with self.db.transaction():
            self.db.execute("DELETE FROM custom_rules WHERE id = ?", (rid,))
        return True

    def custom_rule_policy_references(self, rid: str) -> list[dict]:
        """Policy versions (active or draft) that attach this custom rule via refs or baked rules."""
        rid = (rid or "").strip().upper()
        import yaml as _yaml
        out = []
        for row in self.db.execute("SELECT version, status, yaml FROM policy_versions WHERE status IN ('active','draft')"):
            try:
                raw = _yaml.safe_load(row["yaml"]) or {}
            except Exception:  # noqa: BLE001
                continue
            refs = {str(x).strip().upper() for x in (raw.get("custom_rule_refs") or [])}
            rule_ids = {str(r.get("id", "")).strip().upper() for r in (raw.get("rules") or [])
                        if isinstance(r, dict) and r.get("id")}
            if rid in refs or rid in rule_ids:
                out.append({"version": row["version"], "status": row["status"]})
        return out

    def update_draft_yaml(self, version: int, yaml_text: str) -> None:
        row = self.policy_version(version)
        if not row or row["status"] != "draft":
            raise ValueError(f"v{version} is not a draft")
        self.db.execute("UPDATE policy_versions SET yaml = ? WHERE version = ?", (yaml_text, int(version)))

    def latest_event_by_channel(self) -> dict[str, str]:
        rows = self.db.execute("SELECT channel, MAX(event_ts) AS ts FROM incidents GROUP BY channel")
        return {r["channel"]: r["ts"] for r in rows if r.get("ts")}
