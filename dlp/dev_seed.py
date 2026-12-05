"""Dev-only demo fleet, policy overlay, EDM, and search/shadow evidence for console review."""
from __future__ import annotations

import datetime as dt
import json

import yaml

from . import custom_rules as custom_rules_mod
from .rbac import Principal
from .store import utcnow

_DEMO_POLICY_TAG = "[DEV LOCAL DEMO — shadow search ON, not for production]"

_DEMO_CUSTOM_RULES = [
    {
        "id": "CUST-DEMO-ACME",
        "name": "Demo: Acme internal project code",
        "rule_type": "keywords",
        "severity": "medium",
        "action": "alert",
        "channels": ["email", "network"],
        "spec": {"keywords": ["ACME-INTERNAL", "PROJECT-ZETA"]},
    },
    {
        "id": "CUST-DEMO-IBAN",
        "name": "Demo: MY business account prefix",
        "rule_type": "regex",
        "severity": "high",
        "action": "alert",
        "channels": ["endpoint", "cloud"],
        "spec": {"pattern": r"MY\d{2}[A-Z]{4}\d{12}"},
    },
    {
        "id": "CUST-DEMO-HR",
        "name": "Demo: HR payroll file names",
        "rule_type": "file_type",
        "severity": "medium",
        "action": "alert",
        "channels": ["endpoint", "network"],
        "spec": {"extensions": ["payroll", "payslip"]},
    },
]


def seed_demo_agents(agents_svc) -> int:
    """Register ~12 synthetic agents via heartbeat (mixed OS, rings, one stale, one isolated)."""
    now = utcnow()
    stale_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=4)).isoformat().replace("+00:00", "Z")
    specs = [
        ("win-fin-001", "WS-FIN-01", "windows", "amd64", "1.2.0", "finance-pcs", "pilot", False, now),
        ("win-fin-002", "WS-FIN-02", "windows", "amd64", "1.2.0", "finance-pcs", "pilot", False, now),
        ("win-eng-003", "WS-ENG-03", "windows", "amd64", "1.1.9", "engineering", "broad", False, now),
        ("win-hr-004", "WS-HR-04", "windows", "x86", "1.2.0", "hr", "broad", False, now),
        ("win-sales-005", "WS-SALES-05", "windows", "amd64", "1.2.0", "sales", "broad", True, now),
        ("lin-dev-006", "lnx-dev-06", "linux", "amd64", "1.2.0", "engineering", "broad", False, now),
        ("lin-ops-007", "lnx-ops-07", "linux", "amd64", "1.1.8", "operations", "broad", False, now),
        ("mac-mkt-008", "MAC-MKT-08", "macos", "arm64", "1.2.0", "marketing", "pilot", False, now),
        ("mac-exec-009", "MAC-EXEC-09", "macos", "arm64", "1.2.0", "executive", "pilot", False, now),
        ("win-stale-010", "WS-STALE-10", "windows", "amd64", "1.0.5", "contractors", "broad", False, stale_at),
        ("win-iso-011", "WS-ISO-11", "windows", "amd64", "1.2.0", "incident-response", "broad", False, now),
        ("lin-pilot-012", "lnx-pilot-12", "linux", "amd64", "1.2.0", "pilot", "pilot", False, now),
    ]
    n = 0
    for aid, host, osn, arch, ver, group, ring, stale, seen in specs:
        prot = {"service_protected": True, "files_protected": True, "config_protected": True}
        if aid == "win-iso-011":
            prot["network_isolated"] = True
        agents_svc.heartbeat({
            "agent_id": aid,
            "host": host,
            "os": osn,
            "arch": arch,
            "version": ver,
            "user": f"{host.split('-')[0].lower()}@acme.example",
            "queue_depth": 0,
            "protection": prot,
            "run_mode": "installed-service",
            "policy": {"serial": 12, "version": "42", "fetched_at": now},
            "channels": {"usb": True, "clipboard": True, "browser": True},
        }, f"dev-seed:{host}")
        agents_svc.db.execute(
            "UPDATE agents SET device_group = ?, update_ring = ?, last_seen = ?, status = 'active' WHERE agent_id = ?",
            (group, ring, seen, aid),
        )
        if stale:
            agents_svc.db.execute("UPDATE agents SET last_seen = ? WHERE agent_id = ?", (stale_at, aid))
        n += 1
    return n


def seed_demo_edm(edm, actor: str = "dev-fixtures") -> dict:
    exact = edm.create_exact(
        "demo-customer-ids",
        ["CUST-10001", "CUST-10002", "ACME-GOLD-8842", "MYKAD-991399-14-1234"],
        actor,
    )
    doc = edm.create_document(
        "demo-confidential-memo",
        b"Confidential transfer memo\nAmount: MYR 50,000\nBeneficiary: Acme Holdings\n",
        actor,
        filename="memo.txt",
    )
    return {"exact": exact, "document": doc}


def _dev_principal(name: str, roles: list[str]) -> Principal:
    return Principal(name, roles, [])


def seed_demo_custom_rules(store, actor: str = "dev-seed") -> list[str]:
    ids: list[str] = []
    for raw in _DEMO_CUSTOM_RULES:
        norm = custom_rules_mod.normalize_rule(raw)
        store.upsert_custom_rule(norm, actor)
        ids.append(norm["id"])
    return ids


def seed_demo_policy(svc, store) -> dict:
    """Activate a dev-only policy overlay: investigator search + violation shadow copies + demo custom rules."""
    author = _dev_principal("sam", ["admin", "policy_author"])
    approver = _dev_principal("priya", ["policy_approver"])
    rule_ids = seed_demo_custom_rules(store)
    active = store.active_policy()
    if not active:
        return {"skipped": True, "reason": "no active policy"}
    raw = yaml.safe_load(active["yaml"])
    base_name = str(raw.get("name") or "policy")
    if _DEMO_POLICY_TAG not in base_name:
        raw["name"] = f"{base_name} {_DEMO_POLICY_TAG}"
    raw["search"] = {"enabled": True}
    for ch_key in ("endpoint", "network", "email", "cloud"):
        ch = raw.get("channels", {}).get(ch_key) or {}
        ch["shadow_copy_on_violation"] = True
        raw.setdefault("channels", {})[ch_key] = ch
    refs = list(dict.fromkeys([*(raw.get("custom_rule_refs") or []), *rule_ids]))
    raw["custom_rule_refs"] = refs
    yaml_text = yaml.safe_dump(raw, sort_keys=False)
    v = svc.submit_draft(yaml_text, author, "DEV: enable search/shadow + demo custom rules")
    test = svc.test_version(v, author)
    if not test.get("passed"):
        return {"draft_version": v, "activated": False, "test": test}
    svc.approve(v, approver, "DEV: approve console demo overlay")
    return {"draft_version": v, "activated": True, "custom_rules": rule_ids, "tag": _DEMO_POLICY_TAG}


def seed_demo_resolutions(store, *, fraction: float = 0.24) -> int:
    """Mark a slice of open incidents resolved with realistic close times (demo MTTR/MTTC widgets)."""
    import random

    rows = store.db.execute(
        "SELECT seq, created_at FROM incidents WHERE status IN ('open','in_progress') AND resolved_at IS NULL "
        "ORDER BY seq",
    )
    rng = random.Random(42)
    n = 0
    outcomes = [
        ("resolved", "Contained and closed in demo review"),
        ("resolved", "Policy violation remediated"),
        ("resolved", "Analyst closed after containment"),
        ("accepted_risk", "Risk accepted with manager approval"),
    ]
    for r in rows or []:
        if rng.random() > fraction:
            continue
        try:
            created = dt.datetime.fromisoformat(str(r["created_at"]).replace("Z", "+00:00"))
        except ValueError:
            continue
        hours = rng.uniform(1.5, 52.0)
        resolved = created + dt.timedelta(hours=hours)
        st, res = rng.choice(outcomes)
        store.db.execute(
            "UPDATE incidents SET status = ?, resolved_at = ?, resolution = ?, updated_at = ? WHERE seq = ?",
            (st, resolved.isoformat(timespec="seconds"), res, resolved.isoformat(timespec="seconds"), r["seq"]),
        )
        n += 1
    return n


def backfill_shadow_copies(store, *, limit: int = 8) -> int:
    """Populate shadow copies from redacted evidence samples so dev Search returns hits."""
    rows = store.db.execute(
        "SELECT i.seq, i.retention_until, i.evidence_enc FROM incidents i "
        "LEFT JOIN incident_shadow_copies s ON s.incident_seq = i.seq "
        "WHERE s.incident_seq IS NULL AND i.evidence_enc IS NOT NULL ORDER BY i.seq DESC LIMIT ?",
        (limit * 3,),
    )
    n = 0
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    for r in rows or []:
        try:
            ev = json.loads(store._fernet.decrypt(r["evidence_enc"].encode()))
        except Exception:  # noqa: BLE001
            continue
        parts = []
        for samples in (ev.get("samples") or {}).values():
            if not isinstance(samples, list):
                continue
            for s in samples:
                if isinstance(s, str) and len(s.strip()) > 8:
                    parts.append({"name": "sample", "text": s[:2000]})
                    break
            if parts:
                break
        if not parts:
            subj = ev.get("subject") or ev.get("url") or ev.get("src_path")
            if isinstance(subj, str) and len(subj) > 4:
                parts = [{"name": "meta", "text": subj[:500]}]
        if not parts:
            continue
        enc = store._fernet.encrypt(json.dumps(parts).encode()).decode()
        store.db.execute(
            "INSERT INTO incident_shadow_copies(incident_seq, content_enc, bytes, created_at, expires_at) "
            "VALUES (?,?,?,?,?)",
            (r["seq"], enc, sum(len(p["text"]) for p in parts), now, r["retention_until"]),
        )
        n += 1
        if n >= limit:
            break
    return n