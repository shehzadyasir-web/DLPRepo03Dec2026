"""Personal Data Protection Act 2010 (Malaysia) evidence, including 2024 amendment breach-notification themes.

This module complements existing PCI DSS (`dlp/pci.py`) and BNM RMiT (`dlp/rmit.py`) reports. It does not
certify PDPA compliance; licensed financial institutions still need legal and operational breach processes.
"""
from __future__ import annotations

import csv
import io
from typing import Any

from .store import utcnow

ACT = "Personal Data Protection Act 2010 (Act 709)"
AMENDMENT = "Personal Data Protection (Amendment) Act 2024 (data breach notification)"
PDPC_GUIDE = "https://www.pdp.gov.my"
CONTROL_FIELDS = ("reference", "topic", "related", "application_evidence", "institution_review")


def _open_incidents(store, allowed: list[str] | None, severity: str | None = None) -> int:
    sql = ("SELECT COUNT(*) AS n FROM incidents WHERE status NOT IN "
           "('resolved','false_positive','accepted_risk')")
    args: list[Any] = []
    if allowed:
        sql += f" AND channel IN ({','.join('?' * len(allowed))})"
        args.extend(allowed)
    if severity:
        sql += " AND severity = ?"
        args.append(severity)
    rows = store.db.execute(sql, args)
    return int(rows[0]["n"]) if rows else 0


def _rules_with_detectors(policy, detectors: set[str], allowed: list[str] | None) -> list[str]:
    if not policy:
        return []
    out = []
    for rule in policy.rules:
        if not rule.enabled:
            continue
        if allowed and not any(ch.value in allowed for ch in rule.channels):
            continue
        for ident_id in rule.identifiers:
            ident = policy.identifiers.get(ident_id)
            if ident and ident.spec.get("detector") in detectors:
                out.append(rule.id)
                break
    return sorted(set(out))


def report(svc, store, settings, allowed: list[str] | None, notifier=None) -> dict:
    policy, stale = svc.policy_service.current()
    pci = (policy.pci if policy else {}) or {}
    ev = (policy.evidence if policy else {}) or {}
    retention_days = int(ev.get("days") or 30)
    min_retention = int(pci.get("min_incident_retention_days", 365))

    mykad_rules = _rules_with_detectors(policy, {"my_mykad"}, allowed)
    personal_rules = _rules_with_detectors(policy, {"my_mykad", "customer_records", "pk_cnic", "us_ssn"}, allowed)
    modes = ""
    if policy:
        channels = []
        for channel, ch in policy.channels.items():
            if allowed and channel.value not in allowed:
                continue
            rules = [r for r in policy.rules if r.enabled and channel in r.channels]
            channels.append(f"{channel.value} ({ch.mode}, {len(rules)} rules)")
        modes = "; ".join(channels)

    notify_desc = "No outbound alert integration configured."
    if notifier is not None:
        st = notifier.status()
        bits = []
        if st.get("siem"):
            bits.append(f"SIEM ({st['siem']})")
        if st.get("webhook"):
            bits.append(f"webhook ({st['webhook']})")
        if st.get("email_recipients"):
            bits.append(f"e-mail ({st['email_recipients']} recipient(s))")
        notify_desc = (
            f"Alert channels: {', '.join(bits)}; minimum severity {st.get('alert_min_severity', 'medium')}."
            if bits
            else "Notifier loaded but no SIEM, webhook or e-mail destination is set."
        )

    open_critical = _open_incidents(store, allowed, "critical")
    open_all = _open_incidents(store, allowed, None)

    controls = [
        ("PDPA s.9", "Security principle – technical and organisational measures",
         "RMiT Appendix 5 B.1; PCI DSS Req 3–4",
         f"MFA required for console users (DLP_REQUIRE_MFA={1 if settings.require_mfa else 0}); "
         f"evidence encrypted at rest; RBAC and hash-chained audit log. Channel policy: {modes or 'unavailable'}.",
         "Confirm security policies, access reviews and encryption for all personal-data systems including backups."),
        ("PDPA s.7", "Notice and choice (purpose of processing)",
         "",
         "DLP processes incidents and optional evidence under configured policy rules; "
         "it does not collect data-subject consent. Policy version "
         f"{policy.version if policy else 'n/a'} ({'cached' if stale else 'current' if policy else 'unavailable'}).",
         "Maintain privacy notices and lawful-basis records for each processing activity the DLP monitors."),
        ("PDPA s.10", "Retention limit",
         "PCI DSS Req 10.5.1",
         f"Incident history retention target: {min_retention} days (policy org settings). "
         f"Optional full-content evidence retention: {retention_days} days when enabled.",
         "Align retention schedules with records-management policy and secure disposal procedures."),
        ("PDPA s.40", "Sensitive personal data",
         "RMiT Appendix 5 B.4",
         f"{len(mykad_rules)} enabled rule(s) reference the MyKad detector ({', '.join(mykad_rules[:6])}"
         f"{', …' if len(mykad_rules) > 6 else ''}). "
         f"{len(personal_rules)} rule(s) cover personal identifiers in this scope.",
         "Verify discovery and controls for national ID and customer record data at each channel."),
        ("PDPA s.44A", "Data breach – notify Commissioner (2024 amendment)",
         "PCI DSS Req 12.10.1",
         f"{notify_desc} Open critical incidents in scope: {open_critical}; all open: {open_all}. "
         "PCI 12.10.7 workflow covers unexpected stored PAN; extend institution playbooks for all personal-data breaches.",
         "Establish and test a personal-data breach procedure including PDPC notification within 72 hours where required."),
        ("PDPA s.129", "Cross-border transfer",
         "",
         f"PAN evidence handling mode: {pci.get('pan_evidence', 'masked')}. "
         "Cloud and network channels record destination metadata for review.",
         "Document cross-border transfers, safeguards and vendor contracts for off-shore processing."),
    ]
    return {
        "framework": ACT,
        "amendment_note": AMENDMENT,
        "generated_at": utcnow(),
        "source": PDPC_GUIDE,
        "policy_version": policy.version if policy else None,
        "policy_state": ("unavailable" if not policy else "cached" if stale else "current"),
        "controls": [dict(zip(CONTROL_FIELDS, row)) for row in controls],
        "disclaimer": (
            "Evidence to support a PDPA programme for licensed financial institutions in Malaysia. "
            "This is not legal advice or a compliance attestation. RMiT and PCI DSS reports remain separate."
        ),
    }


def to_csv(evidence: dict) -> str:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    metadata = ("framework", "amendment_note", "generated_at", "source", "policy_state")
    writer.writerow((*metadata, *CONTROL_FIELDS))
    for control in evidence["controls"]:
        writer.writerow([evidence[field] for field in metadata] + [control[field] for field in CONTROL_FIELDS])
    return buf.getvalue()