"""Console home page (/api/overview) and bulk incident actions (/api/incidents/bulk)."""
from __future__ import annotations

import datetime as dt


def _overview_window_items(items: list[dict], days: int = 14) -> list[dict]:
    """Match store.Store.overview: counts use created_at within the last ``days`` calendar days."""
    now = dt.datetime.now(dt.timezone.utc)
    start = (now - dt.timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    cutoff = start.isoformat(timespec="seconds")
    return [i for i in items if i["created_at"] >= cutoff]


def load(client, H):
    assert client.post("/api/dev/load-fixtures", headers=H("sam")).status_code == 200


def items(client, H, who="sam", q=""):
    return client.get(f"/api/incidents?limit=200{q}", headers=H(who)).json["items"]


def test_overview_counts_match_the_incident_list(client, H):
    load(client, H)
    o = client.get("/api/overview", headers=H("sam")).json
    allinc = items(client, H)
    open_ = [i for i in allinc if i["status"] in ("open", "in_progress")]
    assert o["open_total"] == len(open_)
    assert sum(o["open_by_severity"].values()) == len(open_)
    assert len(o["days"]) == 14 and all(set(d) == {"day", "n"} for d in o["days"])
    assert len(o["latest"]) <= 8 and o["top_rules"]
    # admin sees every optional part
    for k in ("agents", "pci", "integrations", "security_24h"):
        assert k in o, k


def test_overview_splits_pc_outcomes_from_unverified_gateway(client, H):
    load(client, H)
    o = client.get("/api/overview", headers=H("sam")).json
    allinc = _overview_window_items(items(client, H))
    pc_keys = ("blocked", "removed_after_write", "completed")
    pc = [i for i in allinc if i["outcome"] in pc_keys]
    gw = [i for i in allinc if i["outcome"] == "not_verified"]
    ov = [i for i in allinc if i["outcome"] == "allowed_override"]
    assert o["happened_on_pc"]["total"] == len(pc)
    assert o["happened_on_pc"]["by_outcome"]["completed"] == sum(1 for i in pc if i["outcome"] == "completed")
    assert o["happened_on_pc"]["allowed_override"] == len(ov)
    assert o["would_have_if_gateway"]["total"] == len(gw)
    assert o["happened_on_pc"]["total"] == sum(o["happened_on_pc"]["by_outcome"].values())
    assert "not_verified" not in o["happened_on_pc"]["by_outcome"]
    assert "Not mixed" in o["would_have_if_gateway"]["note"]
    window = o["happened_on_pc"]["total"] + o["would_have_if_gateway"]["total"] + o["happened_on_pc"]["allowed_override"]
    assert window <= len(allinc)


def test_overview_parts_follow_permissions_and_channel_scope(client, H):
    load(client, H)
    ana = client.get("/api/overview", headers=H("ana")).json
    assert not ({"agents", "integrations", "security_24h"} & set(ana))
    eli = client.get("/api/overview", headers=H("eli")).json        # email-only analyst
    assert all(i["channel"] == "email" for i in eli["latest"])
    assert eli["open_total"] <= ana["open_total"]
    assert client.get("/api/overview").status_code == 401


def test_bulk_assign_and_close_are_audited_per_incident(client, H):
    load(client, H)
    ids = [i["id"] for i in items(client, H)[:3]]
    r = client.post("/api/incidents/bulk", headers=H("ana"), json={"ids": ids, "action": "assign", "assignee": "ana"})
    assert r.status_code == 200 and r.json["changed"] == ids and r.json["skipped"] == []
    assert all(client.get(f"/api/incidents/{i}", headers=H("ana")).json["assignee"] == "ana" for i in ids)
    # closing needs a resolution note
    r = client.post("/api/incidents/bulk", headers=H("ana"), json={"ids": ids, "action": "status", "status": "resolved"})
    assert r.status_code == 400
    r = client.post("/api/incidents/bulk", headers=H("ana"),
                    json={"ids": ids, "action": "status", "status": "false_positive", "resolution": "test data"})
    assert r.status_code == 200
    assert all(client.get(f"/api/incidents/{i}", headers=H("ana")).json["status"] == "false_positive" for i in ids)
    audit = client.get("/api/audit?limit=200", headers=H("aud")).json
    entries = audit["entries"] if isinstance(audit, dict) else audit
    per = [e for e in entries if e["action"] == "incident.status" and e.get("target") in ids]
    assert len(per) == 3
    assert any(e["action"] == "incident.bulk" for e in entries)


def test_overview_exposes_open_queue_counts(client, H):
    load(client, H)
    o = client.get("/api/overview", headers=H("sam")).json
    open_ = [i for i in items(client, H) if i["status"] in ("open", "in_progress")]
    assert o["queue"]["active"] == o["open_total"] == len(open_)
    assert o["queue"]["unassigned"] == sum(1 for i in open_ if not i.get("assignee"))
    assert o["queue"]["high_critical"] == sum(1 for i in open_ if i["severity"] in ("high", "critical"))
    assert o["queue"]["open"] + o["queue"]["in_progress"] == o["queue"]["active"]
    s = client.get("/api/stats", headers=H("sam")).json
    assert s["queue"] == o["queue"]


def test_incident_list_accepts_queue_filters(client, H):
    load(client, H)
    hot = client.get("/api/incidents?severity=critical,high&status=open,in_progress&limit=200",
                     headers=H("ana")).json["items"]
    assert hot and all(i["severity"] in ("critical", "high") for i in hot)
    assert all(i["status"] in ("open", "in_progress") for i in hot)
    pc = client.get("/api/incidents?outcome=blocked,removed_after_write,completed&limit=200",
                    headers=H("ana")).json["items"]
    assert pc and all(i["outcome"] in ("blocked", "removed_after_write", "completed") for i in pc)
    none = client.get("/api/incidents?assignee=__unassigned__&status=open,in_progress&limit=200",
                      headers=H("ana")).json["items"]
    assert none and all(not i.get("assignee") for i in none)
    iid = none[0]["id"]
    assert client.post(f"/api/incidents/{iid}/assign", headers=H("ana"), json={"assignee": "ana"}).status_code == 200
    after = {i["id"] for i in client.get("/api/incidents?assignee=__unassigned__&status=open,in_progress&limit=200",
                                         headers=H("ana")).json["items"]}
    assert iid not in after
    mine = client.get("/api/incidents?assignee=ana&limit=200", headers=H("ana")).json["items"]
    assert any(i["id"] == iid for i in mine)


def test_bulk_skips_incidents_outside_the_channel_scope_and_needs_permission(client, H):
    load(client, H)
    allinc = items(client, H)
    email = next(i["id"] for i in allinc if i["channel"] == "email")
    other = next(i["id"] for i in allinc if i["channel"] != "email")
    r = client.post("/api/incidents/bulk", headers=H("eli"), json={"ids": [email, other], "action": "assign", "assignee": "eli"})
    assert r.json["changed"] == [email] and r.json["skipped"] == [other]
    assert client.get(f"/api/incidents/{other}", headers=H("sam")).json["assignee"] != "eli"
    assert client.post("/api/incidents/bulk", headers=H("val"), json={"ids": [email], "action": "assign"}).status_code == 403
    assert client.post("/api/incidents/bulk", headers=H("ana"), json={"ids": [], "action": "assign"}).status_code == 400
    assert client.post("/api/incidents/bulk", headers=H("ana"), json={"ids": [email], "action": "delete"}).status_code == 400


def test_admin_cannot_assign_incidents_analyst_can(client, H):
    """incident.update is analyst-only. Admin 403 is RBAC, not a console bug."""
    load(client, H)
    iid = items(client, H)[0]["id"]
    assert client.post(f"/api/incidents/{iid}/assign", headers=H("sam"), json={"assignee": "sam"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/status", headers=H("sam"),
                       json={"status": "in_progress"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/assign", headers=H("ana"), json={"assignee": "ana"}).status_code == 200
    assert client.get(f"/api/incidents/{iid}", headers=H("ana")).json["assignee"] == "ana"
