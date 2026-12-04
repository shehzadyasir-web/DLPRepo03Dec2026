"""Dev-only demo fleet and EDM samples for console review."""
from __future__ import annotations

import datetime as dt
from .store import utcnow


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