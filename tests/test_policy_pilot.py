"""Pilot policies per device group (improvement plan: the laptop test had to swap the whole console's policy).

A draft can be applied to named endpoint device groups only: same two-person rule as activation, a fresh dry-run
test, audited. Agents in those groups get the pilot's bundle and endpoint mode; the server decides their events
with the pilot; every other agent keeps the active policy.
"""
from __future__ import annotations

import pytest
import yaml

from conftest import auth as H
from dlp.rbac import Principal
from dlp.service import LifecycleError

MARK = "DLPTEST-SYNTHETIC-7Q2X"
PILOT = {"version": 1, "name": "Pilot: synthetic marker, endpoint enforce",
         "org": {"internal_domains": ["acme.example"], "approved_destinations": []},
         "channels": {c: {"mode": "enforce" if c == "endpoint" else "monitor", "failure_mode": "fail_open"}
                      for c in ("network", "email", "endpoint", "cloud")},
         "identifiers": {"test_marker": {"keywords": [MARK]}},
         "rules": [{"id": "R-TEST-PILOT", "name": "Synthetic marker copied to removable storage", "severity": "high",
                    "action": "quarantine", "channels": ["endpoint"],
                    "when": {"identifiers": ["test_marker"], "min_matches": 1, "event_types": ["file_copy"]}}]}


def enroll(client, group, aid, host):
    t = client.post("/api/agent-enrollment-tokens", headers=H("sam"),
                    json={"label": f"{group} rollout", "device_group": group, "uses": 1, "days": 1}).json["token"]
    r = client.post("/api/agent/enroll", json={"enrollment_token": t, "agent_id": aid, "host": host,
                                               "os": "windows", "arch": "amd64", "version": "1.2.18"})
    assert r.status_code == 200, r.json
    return {"Authorization": "Bearer " + r.json["credential"]}, r.json


def heartbeat(client, hdr, aid, host):
    r = client.post("/api/agent/heartbeat", headers=hdr, json={"agent_id": aid, "host": host, "os": "windows",
                                                              "arch": "amd64", "version": "1.2.18"})
    assert r.status_code == 200, r.json
    return r.json


def usb_event(eid, text):
    return {"type": "file_copy", "id": eid, "ts": "2026-11-29T09:00:00Z", "user": "erin@acme.example",
            "os": "windows", "content": text, "size": len(text), "dst_path": "E:/x.txt",
            "device": {"vid": "0781", "pid": "557c", "serial": "4C53", "vendor": "SanDisk", "product": "Cruzer",
                       "kind": "usb_mass_storage", "id": "0781:557c:4C53"}}


def test_pilot_applies_only_to_its_device_group(client, app, P):
    svc, st = app.config["SVC"], app.config["STORE"]
    v = svc.submit_draft(yaml.safe_dump(PILOT, sort_keys=False), P("paul"), "pilot for the laptop test group")
    with pytest.raises(LifecycleError, match="no dry-run test"):
        svc.start_pilot(v, ["laptop-test"], P("priya"), "laptop USB test, owner approved")
    svc.test_version(v, P("paul"))
    with pytest.raises(LifecycleError, match="two-person"):
        svc.start_pilot(v, ["laptop-test"], Principal("paul", ["policy_approver"]), "laptop USB test, owner approved")
    with pytest.raises(LifecycleError, match="reason"):
        svc.start_pilot(v, ["laptop-test"], P("priya"), "short")
    pilot_hdr, enr = enroll(client, "laptop-test", "ag-pilot000000001", "WS-PILOT")
    other_hdr, _ = enroll(client, "finance-pcs", "ag-other000000001", "WS-FIN-01")
    serial_before = heartbeat(client, other_hdr, "ag-other000000001", "WS-FIN-01")["policy_serial"]

    r = svc.start_pilot(v, ["laptop-test"], P("priya"), "laptop USB test, owner approved")
    assert r["groups"] == ["laptop-test"]

    # agents: the pilot group gets the pilot's mode and bundle, everyone else keeps the active policy
    cp = heartbeat(client, pilot_hdr, "ag-pilot000000001", "WS-PILOT")
    co = heartbeat(client, other_hdr, "ag-other000000001", "WS-FIN-01")
    assert cp["endpoint_mode"] == "enforce" and cp["policy_version"] == v
    assert co["endpoint_mode"] == "monitor" and co["policy_version"] != v
    assert cp["policy_serial"] >= serial_before and co["policy_serial"] == cp["policy_serial"]
    bp = client.get("/api/agent/policy", headers=pilot_hdr).json
    bo = client.get("/api/agent/policy", headers=other_hdr).json
    assert bp["policy_version"] == v and bo["policy_version"] != v and bp["bundle"] != bo["bundle"]

    # server-side decisions follow the device group stamped from the credential
    ip = client.post("/api/ingest/endpoint", headers=pilot_hdr, json=usb_event("p-1", f"{MARK} test")).json
    io = client.post("/api/ingest/endpoint", headers=other_hdr, json=usb_event("o-1", f"{MARK} test")).json
    assert ip["decisions"][0]["rules"] == ["R-TEST-PILOT"] and ip["decisions"][0]["mode"] == "enforce"
    assert any("pilot policy" in n for n in ip["decisions"][0]["notes"])
    assert "R-TEST-PILOT" not in io["decisions"][0]["rules"]

    # one pilot per group; the versions list shows it; the agent list names the pilot
    v2 = svc.submit_draft(yaml.safe_dump(PILOT, sort_keys=False), P("paul"), "second pilot")
    svc.test_version(v2, P("paul"))
    with pytest.raises(LifecycleError, match="already piloting"):
        svc.start_pilot(v2, ["laptop-test"], P("priya"), "clashing pilot for the same group")
    row = next(x for x in client.get("/api/policy/versions", headers=H("priya")).json["versions"] if x["version"] == v)
    assert row["pilot_groups"] == ["laptop-test"] and row["pilot_by"] == "priya"
    ag = {a["host"]: a for a in client.get("/api/agents", headers=H("sam")).json["items"]}
    assert ag["WS-PILOT"]["pilot_policy_version"] == v and ag["WS-FIN-01"]["pilot_policy_version"] is None

    # ending the pilot returns the group to the active policy with a newer serial (agents refuse older ones)
    svc.end_pilot(v, P("priya"), "test finished")
    cp2 = heartbeat(client, pilot_hdr, "ag-pilot000000001", "WS-PILOT")
    assert cp2["endpoint_mode"] == "monitor" and cp2["policy_version"] != v
    assert cp2["policy_serial"] >= cp["policy_serial"]
    acts = [e["action"] for e in st.audit_entries(100)]
    assert "policy.pilot_start" in acts and "policy.pilot_end" in acts


def test_pilot_endpoints_need_the_approver_role(client):
    assert client.post("/api/policy/versions/1/pilot", headers=H("paul"),
                       json={"groups": "x", "reason": "a long enough reason"}).status_code == 403
    assert client.post("/api/policy/versions/1/end-pilot", headers=H("ana"), json={"reason": "x"}).status_code == 403
