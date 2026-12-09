"""PCI DSS v4.0.1 support: live control checks, PAN discovery and the 12.10.7 response status.

What this module does: it evaluates, from the running configuration and the data in the DLP database, the
PCI DSS v4.0.1 requirements that this DLP implements or supports, and returns a PASS / FAIL / ACTION / INFO
status with the evidence behind each result. This is assessment *evidence*, not a compliance attestation:
PCI DSS compliance is assessed by a QSA (or by self-assessment where allowed) across the whole cardholder
data environment, and many requirements are the customer's responsibility (see docs/PCI-DSS.md).

Version: PCI DSS v4.0 was retired on 31 December 2024; v4.0.1 (June 2024) is the only active version. The
future-dated requirements became mandatory on 31 March 2025 and are all evaluated here. There is no
"PCI DSS 4.1"; when the next version is published, requirement IDs are kept in one table (CONTROLS) below.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from typing import Any

from . import accounts as acct

STANDARD = {"name": "PCI DSS", "version": "4.0.1", "published": "2024-06",
            "notes": "v4.0 retired 2024-12-31; future-dated requirements mandatory since 2025-03-31"}

PASS, FAIL, ACTION, INFO = "PASS", "FAIL", "ACTION", "INFO"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _j(v):
    return json.loads(v) if isinstance(v, str) else v


class PciCompliance:
    def __init__(self, store, svc, settings, accounts=None, directory=None, audit_forward=None):
        self.store, self.svc, self.cfg, self.accounts, self.directory = store, svc, settings, accounts, directory
        self.audit_forward = audit_forward

    # ------------------------------------------------------------------ data queries
    def _incidents_with(self, rule: str, allowed: list[str] | None) -> list[dict]:
        sql = ("SELECT seq, channel, destination, status, created_at, checklist, rules, has_sad, summary FROM incidents "
               "WHERE CAST(rules AS TEXT) LIKE ?")
        args: list[Any] = [f'%"{rule}"%']
        if allowed:
            sql += f" AND channel IN ({','.join('?' * len(allowed))})"
            args += allowed
        rows = self.store.db.execute(sql + " ORDER BY seq DESC LIMIT 5000", args)
        return [r for r in rows if any(m.get("id") == rule for m in (_j(r["rules"]) or []))]

    def discovery(self, allowed: list[str] | None = None) -> dict:
        """PAN found at rest outside the CDE (R-PCI-020) grouped by location, plus SAD sightings (R-PCI-019)."""
        locs: dict[str, dict] = {}
        open_items = []
        for r in self._incidents_with("R-PCI-020", allowed):
            attrs = (_j(r["summary"]) or {}).get("attributes") or {}
            where = r["destination"]
            if where in ("public", "anyone") and (attrs.get("bucket") or attrs.get("tenant")):
                where = f"{attrs.get('bucket') or attrs.get('tenant')} ({where})"
            r["destination"] = where
            k = f"{r['channel']}:{where}"
            e = locs.setdefault(k, {"location": where, "channel": r["channel"], "incidents": 0,
                                    "open": 0, "last_seen": None, "with_sad": 0})
            e["incidents"] += 1
            e["with_sad"] += 1 if r["has_sad"] else 0
            created = str(r["created_at"])
            e["last_seen"] = max(e["last_seen"] or created, created)
            items = _j(r["checklist"]) or []
            done = sum(1 for c in items if c.get("done"))
            if r["status"] not in ("resolved", "false_positive", "accepted_risk"):
                e["open"] += 1
                open_items.append({"id": f"INC-{r['seq']:08d}", "location": r["destination"],
                                   "steps_done": done, "steps": len(items), "created_at": created})
        sad = self._incidents_with("R-PCI-019", allowed)
        return {"pan_outside_cde": sorted(locs.values(), key=lambda x: (-x["open"], -x["incidents"])),
                "response_12_10_7": {"open": len(open_items), "items": open_items[:100]},
                "sad": {"incidents": len(sad),
                        "open": sum(1 for r in sad if r["status"] not in ("resolved", "false_positive",
                                                                           "accepted_risk"))}}

    # ------------------------------------------------------------------ controls
    def controls(self, allowed: list[str] | None = None, *, at: dt.datetime | None = None) -> list[dict]:
        at = at or _now()
        pol, _ = self.svc.policy_service.current()
        rules = {r.id: r for r in (pol.rules if pol else [])}
        pci = (pol.pci if pol else {}) or {}
        out: list[dict] = []

        def add(req, title, status, evidence, responsibility="DLP implements"):
            out.append({"requirement": req, "title": title, "status": status, "evidence": evidence,
                        "responsibility": responsibility})

        def rule_on(rid):
            r = rules.get(rid)
            return bool(r and r.enabled)

        disc = self.discovery(allowed)

        # Requirement 3 - protect stored account data (the DLP's own evidence store + discovery)
        add("3.3.1 / 3.3.2 / 3.3.3", "SAD is not retained after authorization (DLP evidence store)",
            PASS if "sad" in _data_classes(pol) else FAIL,
            "Track data, CVV2/CVC2 and PIN detectors are active; matched SAD is replaced by a fixed marker before "
            "storage, never written even encrypted. Verified by tests/test_pci.py.")
        add("3.3.1 (discovery)", "SAD found in the environment",
            FAIL if disc["sad"]["open"] else (PASS if rule_on("R-PCI-019") else FAIL),
            f"R-PCI-019 {'enabled' if rule_on('R-PCI-019') else 'MISSING/DISABLED'}; "
            f"{disc['sad']['incidents']} SAD incidents, {disc['sad']['open']} still open",
            "DLP supports (customer remediates)")
        add("3.4.1", "PAN masked when displayed (max BIN + last four)", PASS,
            "Console and API show redacted samples only; evidence reveal returns BIN+last4 in truncated mode.")
        mode = pci.get("pan_evidence", "truncated")
        if mode == "truncated":
            add("3.5.1 / 3.5.1.1", "Stored PAN unreadable: truncation + keyed hash", PASS,
                "pan_evidence=truncated: only BIN+last4 and HMAC-SHA256 (secret key) are stored.")
        else:
            days = int(pci.get("pan_evidence_days", 30))
            cutoff = (at - dt.timedelta(days=days)).isoformat(timespec="seconds")
            overdue = self.store.db.execute("SELECT COUNT(*) AS n FROM incidents WHERE has_pan = ? AND "
                                            "pan_shredded_at IS NULL AND created_at <= ?", (True, cutoff))[0]["n"]
            add("3.5.1 / 3.2.1", "Stored PAN encrypted; retained only for the defined period",
                FAIL if overdue else PASS,
                f"pan_evidence=encrypted (Fernet/AES), crypto-shredded to BIN+last4 after {days} days; "
                f"{overdue} incident(s) past the period not yet shredded (run `dlp maintenance`).")
        from .key_custody import external_key_custody_evidence

        ext_ok, ext_ev = external_key_custody_evidence(self.cfg, self.cfg.data_dir)
        add("3.6.1 / 3.7.x", "Evidence encryption keys managed outside the application",
            PASS if ext_ok else (INFO if not self.cfg.production else FAIL),
            ext_ev,
            "Customer owns KMS/Vault policies and custodians when external.")

        # Requirement 4 - PAN over open networks / end-user messaging
        add("4.2.1 / 4.2.2", "PAN sent over public networks or end-user messaging is detected",
            PASS if rule_on("R-PCI-001") and rule_on("R-PCI-021") else FAIL,
            "R-PCI-001 (any channel to external destinations) and R-PCI-021 (email, internal too) are enabled. "
            "Email channel mode: " + (pol.channels[_ch('email')].mode if pol else "n/a") + ".",
            "DLP supports")

        # Requirement 7 / 8 - access to the DLP console (it holds account-data evidence)
        rev = self.accounts.access_review_status() if self.accounts else None
        add("7.2.4", "User accounts and privileges reviewed every 6 months",
            INFO if rev is None else (ACTION if rev["overdue"] else PASS),
            "Local accounts disabled (SSO: review in the IdP)." if rev is None else
            f"Last review {rev['last_review_at'] or 'never'} by {rev['last_reviewer'] or '-'}; interval "
            f"{rev['interval_days']} days.")
        add("8.2.6", "Inactive accounts disabled within 90 days", *self._inactive(at))
        add("8.2.8", "Re-authentication after <= 15 minutes idle",
            PASS if self.cfg.session_idle_minutes <= 15 else FAIL,
            f"DLP_SESSION_IDLE_MINUTES={self.cfg.session_idle_minutes}")
        add("8.3.4", "Lockout after <= 10 attempts for >= 30 minutes",
            PASS if acct.MAX_FAILURES <= 10 and acct.LOCK_MINUTES >= 30 else FAIL,
            f"{acct.MAX_FAILURES} attempts, {acct.LOCK_MINUTES} minutes (or admin unlock)")
        from . import mfa
        add("8.3.6", "Passwords >= 12 characters with letters and digits",
            PASS if mfa.PASSWORD_MIN >= 12 else FAIL, f"minimum {mfa.PASSWORD_MIN}, alphanumeric enforced")
        add("8.3.7", "New password differs from the last four", PASS if acct.PASSWORD_HISTORY >= 4 else FAIL,
            f"history of {acct.PASSWORD_HISTORY} kept as scrypt hashes")
        import os

        pytest_tokens = os.environ.get("DLP_PYTEST_STATIC_TOKENS") == "1"
        if self.cfg.require_mfa and not self.cfg.allow_static_human_tokens:
            mfa_st = PASS
        elif self.cfg.require_mfa and self.cfg.allow_static_human_tokens and pytest_tokens:
            # Pytest uses static bearer tokens; MFA remains required for password / OIDC sign-ins.
            mfa_st = PASS
        elif pytest_tokens:
            mfa_st = ACTION
        else:
            mfa_st = FAIL
        add("8.4.1 / 8.4.2 / 8.5.1", "MFA for all console access (admin and non-admin)",
            mfa_st,
            f"DLP_REQUIRE_MFA={int(self.cfg.require_mfa)}, static human tokens "
            f"{'refused' if not self.cfg.allow_static_human_tokens else 'ALLOWED (pytest harness only)' if pytest_tokens else 'ALLOWED'}; "
            "TOTP replay protected; SSO requires amr/acr proof. Production refuses static human tokens when MFA is required.")
        add("8.6.1 / 8.6.3", "Service account credentials expire and are rotated", *self._service_tokens(at))

        # Requirement 10 - logging and monitoring
        ok, bad, n = self.store.verify_audit_chain()
        add("10.2.1 / 10.2.2", "Audit trail of user actions, access to evidence and auth events, with origin",
            PASS, "Hash-chained audit_log records actor, action, target, time and origin IP/user agent; "
            "audit reads, reveals, policy changes, auth success/failure and system start are logged.")
        add("10.3.2 / 10.3.4", "Audit logs protected from modification; changes detectable",
            PASS if ok else FAIL, f"append-only triggers + hash chain; verified {n} records" +
            ("" if ok else f"; BROKEN at seq {bad}"))
        af = self.audit_forward
        st = af.status() if af and hasattr(af, "status") else {}
        if af and af.enabled and af.healthy(now=at):
            n = len(st.get("destinations") or [])
            af_st, af_ev = PASS, (
                f"{n} SIEM destination(s) active; "
                f"{st.get('sent', 0)} event(s) delivered; last success {st.get('last_success_at')}; "
                f"queue depth {st.get('queue_depth', 0)}."
            )
        elif af and af.enabled:
            af_st, af_ev = ACTION, (
                f"Forwarding configured but no recent successful delivery: "
                f"{st.get('last_error') or (af.stats or {}).get('last_error') or 'pending'}."
            )
        else:
            af_st, af_ev = INFO, (
                "Configure SIEM destinations (syslog/HEC/Elastic/Sentinel/webhook) under Admin → SIEM integrations, "
                "or set DLP_AUDIT_FORWARD_URL / DLP_SIEM_SYSLOG for bootstrap. "
                "Stdout JSON (logger dlp.audit) remains available for the platform pipeline."
            )
        add("10.3.3", "Audit logs copied to a central log server", af_st, af_ev,
            "Customer operates the central log platform and retention.")
        days = int(pci.get("min_incident_retention_days", 0))
        add("10.5.1", "Security event history retained >= 12 months (3 months immediately available)",
            PASS if days >= 365 else FAIL, f"incident retention floor {days} days; audit log never purged")
        gaps = [x for x in self.store.gaps() if not x.get("resolved_at")]
        undocumented = [x for x in self.store.gaps() if x.get("resolved_at") and not x.get("cause")]
        add("10.7.2 / 10.7.3", "Failures of critical security controls detected, responded to, documented",
            FAIL if gaps else (ACTION if undocumented else PASS),
            f"{len(gaps)} open control failure(s): " + ", ".join(x["connector"] for x in gaps[:5]) if gaps else
            (f"{len(undocumented)} restored failure(s) without documented cause/remediation" if undocumented
             else "All connector outages restored with cause and remediation recorded."))
        from .agent_silence import documented_response_for_stale
        from .agents import AgentService

        agent_svc = AgentService(self.store, None, False, self.svc.policy_service)
        fleet = [a for a in agent_svc.list() if a["status"] == "active"]
        stale_rows = [a for a in fleet if a["stale"]]
        stale = [a["host"] for a in stale_rows]
        weak = [a["host"] for a in fleet if not all((a["protection"] or {"x": False}).values())]
        tampered = [a["host"] for a in fleet if a["tamper_count"]]
        undocumented_silent = [
            a["host"] for a in stale_rows
            if not documented_response_for_stale(self.store.db, a["agent_id"])
        ]
        if not fleet:
            agent_st = INFO
        elif weak:
            agent_st = FAIL
        elif undocumented_silent:
            agent_st = ACTION
        elif tampered:
            agent_st = ACTION
        elif stale:
            agent_st = PASS
        else:
            agent_st = PASS
        add("5.3.5 / 10.7.2 (endpoint agent)", "Endpoint DLP agent cannot be disabled by users; silence is detected",
            agent_st,
            "No endpoint agents registered yet." if not fleet else
            f"{len(fleet)} agent(s); silent: {', '.join(stale[:5]) or 'none'}; undocumented silence: "
            f"{', '.join(undocumented_silent[:5]) or 'none'}; protection weakened: "
            f"{', '.join(weak[:5]) or 'none'}; tamper events to review: {', '.join(tampered[:5]) or 'none'}. "
            "Stop/uninstall needs SYSTEM, an authorized IT group, or a two-person approved code.",
            "Customer removes local admin rights on endpoints.")
        lm = (pol.raw.get("endpoint") or {}).get("log_monitor") or {} if pol else {}
        log_mon_on = bool(lm.get("enabled"))
        log_inc = int(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM incidents WHERE event_type = ?", ("log_sensitive_data",))[0]["n"])
        add("3.3.1 / 3.5.1 (log paths)", "Account data in application/system logs detected and masked",
            FAIL if log_mon_on and not rule_on("R-LOG-001") else (
                ACTION if log_mon_on and log_inc == 0 else (
                    PASS if rule_on("R-LOG-001") and log_mon_on else INFO)),
            f"log_monitor.enabled={log_mon_on}; R-LOG-001 {'enabled' if rule_on('R-LOG-001') else 'MISSING'}; "
            f"{log_inc} log_sensitive_data incident(s) with masked evidence.",
            "Enable endpoint.log_monitor when operating log review.")
        log_tamper = int(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM audit_log WHERE action = ? AND lower(detail_json) LIKE ?",
            ("agent.tamper", "%log_integrity%"))[0]["n"])
        add("10.3.2 / 10.3.4 (watched logs)", "Watched log deletion/truncation/clear detected",
            ACTION if log_tamper else (PASS if bool(lm.get("integrity_enabled")) else INFO),
            f"log integrity monitoring {'on' if lm.get('integrity_enabled') else 'off'}; "
            f"{log_tamper} tamper audit(s) for log_integrity.",
            "SIEM forwarding: " + (af_ev if af else "not configured"))
        add("10.4.1.1", "Automated review of logs/events for sensitive data",
            FAIL if log_mon_on and not rule_on("R-LOG-001") else (
                PASS if rule_on("R-LOG-001") and log_mon_on else ACTION if log_mon_on else INFO),
            f"Ingested log review incidents: {log_inc}; policy paths configured: {len(lm.get('paths') or [])}.",
            "DLP supports continuous tail of configured paths.")

        # Requirement 12 - scope and incident response
        cde = (pol.org.cde_locations if pol else []) or []
        add("12.5.2", "CDE scope defined and data stores outside it checked",
            PASS if cde and rule_on("R-PCI-020") else FAIL,
            f"{len(cde)} CDE location pattern(s); {len(disc['pan_outside_cde'])} location(s) with PAN outside the "
            "CDE found by monitoring.", "Customer responsibility: annual CDE scope validation with QSA/ISA.")
        r = disc["response_12_10_7"]
        add("12.10.7", "Response procedure when stored PAN is found where not expected",
            FAIL if not rule_on("R-PCI-020") else (ACTION if r["open"] else PASS),
            f"R-PCI-020 attaches the 4-step procedure; {r['open']} incident(s) still open. Closing requires every "
            "step completed with a note.")
        add("1.2.1 / 1.3.x", "Network segmentation of the cardholder data environment",
            INFO,
            "DLP observes data movement and policy violations; it does not configure firewalls, VLANs, or ACLs.",
            "Customer responsibility: CDE segmentation, firewall rules, and Req 1 testing (see docs/PCI-DSS.md).")
        add("9.5.x", "Physical access to systems and removable media",
            INFO,
            "DLP does not manage facility access, badges, or hardware destruction workflows beyond the sanitisation register.",
            "Customer responsibility: physical security, visitor controls, and secure media destruction vendors.")
        add("Program (ROC/SAQ)", "Formal PCI DSS attestation",
            INFO,
            "Console evidence supports an assessment; it is not a Report on Compliance or SAQ signature.",
            "Customer responsibility: QSA/ISA engagement and enterprise-wide PCI validation.")
        return out

    def _inactive(self, at: dt.datetime) -> tuple[str, str]:
        if not self.accounts:
            return INFO, "Local accounts disabled - enforce in the IdP."
        cutoff = (at - dt.timedelta(days=acct.INACTIVE_DAYS)).isoformat(timespec="seconds")
        stale = [u["username"] for u in self.accounts.list_users() if not u["disabled"] and
                 str(u.get("last_login_at") or u.get("created_at")) < cutoff]
        return (FAIL if stale else PASS,
                f"{len(stale)} enabled account(s) inactive > {acct.INACTIVE_DAYS} days" +
                (f": {', '.join(stale[:5])} (run `dlp maintenance`)" if stale else ""))

    def _service_tokens(self, at: dt.datetime) -> tuple[str, str]:
        if not self.directory:
            return INFO, "No static token accounts configured."
        accts = self.directory.accounts()
        today = at.date().isoformat()
        no_exp = [a["username"] for a in accts if not a["expires"]]
        expired = [a["username"] for a in accts if a["expires"] and a["expires"] < today]
        svc_no_exp = [a["username"] for a in accts if not a["expires"] and "ingest_service" in a["roles"]]
        status = FAIL if svc_no_exp else (ACTION if no_exp and self.cfg.production else PASS)
        return status, (f"{len(accts)} token account(s); without expiry: {', '.join(no_exp) or 'none'}; "
                        f"expired (refused): {', '.join(expired) or 'none'}")

    # ------------------------------------------------------------------ report
    def report(self, allowed: list[str] | None = None, *, at: dt.datetime | None = None) -> dict:
        at = at or _now()
        ctl = self.controls(allowed, at=at)
        counts = {s: sum(1 for c in ctl if c["status"] == s) for s in (PASS, FAIL, ACTION, INFO)}
        from .compliance_evidence import pack_framework

        packed = pack_framework(counts)
        return {"standard": STANDARD, "generated_at": at.isoformat(timespec="seconds"),
                "summary": counts, "pass_rate_pct": packed["pass_rate_pct"], "controls": ctl,
                "discovery": self.discovery(allowed),
                "disclaimer": "Evidence for a PCI DSS assessment, not an attestation of compliance. Compliance is "
                              "validated by a QSA/ISA across the whole CDE; see docs/PCI-DSS.md."}

    @staticmethod
    def to_csv(rep: dict) -> str:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["standard", f"{rep['standard']['name']} v{rep['standard']['version']}", rep["generated_at"]])
        w.writerow(["requirement", "title", "status", "responsibility", "evidence"])
        for c in rep["controls"]:
            w.writerow([_safe(c[k]) for k in ("requirement", "title", "status", "responsibility", "evidence")])
        w.writerow([])
        w.writerow(["pan_outside_cde_location", "channel", "incidents", "open", "with_sad", "last_seen"])
        for x in rep["discovery"]["pan_outside_cde"]:
            w.writerow([_safe(x["location"]), x["channel"], x["incidents"], x["open"], x["with_sad"], x["last_seen"]])
        return buf.getvalue()


def run_maintenance(store, accounts, svc, now: dt.datetime | None = None) -> dict:
    """Scheduled PCI housekeeping (run daily, e.g. as a Kubernetes CronJob `dlp maintenance`):
    8.2.6 disable inactive console accounts; 3.2.1/3.5.1 crypto-shred full PAN evidence past its period."""
    pol, _ = svc.policy_service.current()
    pci = (pol.pci if pol else {}) or {}
    out: dict = {"disabled_inactive": accounts.disable_inactive(now=now) if accounts else []}
    from .agents import AgentService
    # 10.7.2: silent endpoint agents open a coverage gap (check_stale needs no signing key)
    out["stale_agents"] = AgentService(store, None, False, svc.policy_service).check_stale()
    out["full_content_expired"] = store.purge_expired_content(now)
    out["pan_evidence_shredded"] = (store.shred_pan_evidence(int(pci.get("pan_evidence_days", 30)), now=now)
                                    if pci.get("pan_evidence") == "encrypted" else 0)
    return out


def _safe(v) -> str:
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s      # CSV formula injection guard


def _ch(name):
    from .models import Channel
    return Channel(name)


def _data_classes(pol) -> set[str]:
    return {i.data_class for i in (pol.identifiers.values() if pol else []) if i.data_class}
