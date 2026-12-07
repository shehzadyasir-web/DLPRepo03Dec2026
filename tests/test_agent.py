"""Endpoint agent: server API (both databases) and a live end-to-end run of the real Go agent binary.

The live test builds the agent for the host OS. On Linux the agent uses its documented simulation layer
(platform_other.go): removable drives are directories, protection is a marker file. Everything else - event
format, content extraction, delivery, spooling, approval-code verification, quarantine, tamper reporting - is
the same code that runs on Windows.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

from conftest import ROOT, auth as H
from dlp.agents import STALE_AFTER_SECONDS, verify_code

AID = "ag-0123456789abcdef"


def hb(client, aid=AID, **kw):
    body = {"agent_id": aid, "host": "WS-ERIN", "os": "windows", "arch": "amd64", "version": "1.0.0",
            "user": "erin@acme.example", "protection": {"service_protected": True, "files_protected": True,
                                                         "config_protected": True}, **kw}
    return client.post("/api/agent/heartbeat", headers=H("svc"), json=body)


# ---------------------------------------------------------------------------- API (sqlite + postgres)
def test_heartbeat_registers_and_returns_config(client, app):
    r = hb(client)
    assert r.status_code == 200
    c = r.json
    assert c["endpoint_mode"] == "monitor" and len(c["uninstall_public_key"]) == 43
    assert {"vid": "0951", "pid": "1666", "serial": "ACME-ENC-0001", "users": None} in c["approved_devices"]
    assert hb(client, aid="x").status_code == 400
    assert client.post("/api/agent/heartbeat", headers=H("ana"), json={}).status_code == 403
    lst = client.get("/api/agents", headers=H("sam")).json
    assert lst["summary"]["active"] == 1 and lst["items"][0]["host"] == "WS-ERIN"
    assert lst["items"][0]["run_mode"] is None and "not reported" in lst["items"][0]["run_mode_note"]
    assert client.get("/api/agents", headers=H("ana")).status_code == 403
    hb(client, run_mode="console")
    assert client.get("/api/agents", headers=H("sam")).json["items"][0]["run_mode"] == "console"
    hb(client, run_mode="installed-service")
    assert client.get("/api/agents", headers=H("sam")).json["items"][0]["run_mode"] == "installed-service"
    hb(client, run_mode="invented")
    assert client.get("/api/agents", headers=H("sam")).json["items"][0]["run_mode"] == "installed-service"
    assert any(e["action"] == "agent.register" for e in app.config["STORE"].audit_entries(20))


def test_tamper_events_audited_and_counted(client, app):
    hb(client)
    hb(client, tamper=[{"kind": "bad_code", "detail": "uninstall attempted", "user": "ACME\\erin"},
                       {"kind": "weird"}], protection={"service_protected": False})
    a = client.get("/api/agents", headers=H("sam")).json["items"][0]
    assert a["tamper_count"] == 2 and a["last_tamper"]
    kinds = [e["detail"]["kind"] for e in app.config["STORE"].audit_entries(50, None, "agent.tamper")]
    assert {"bad_code", "other", "protection_weakened"} <= set(kinds)


def test_repeated_tamper_events_are_grouped_in_the_audit_log(client, app):
    """Improvement plan step 1 (found on the dev laptop): an agent without its service reported
    'protection_weakened' on every heartbeat, one audit entry every 30 s. Repeats within an hour are now counted;
    the next entry after the window says how many there were, and tamper_count still counts every heartbeat."""
    agents, st = app.config["AGENTS"], app.config["STORE"]
    weak = {"service_protected": False}
    for _ in range(5):
        hb(client, protection=weak)
    entries = [e for e in st.audit_entries(50, None, "agent.tamper") if e["detail"]["kind"] == "protection_weakened"]
    assert len(entries) == 1
    key = next(k for k in agents._tamper_seen if k[1] == "protection_weakened")
    assert agents._tamper_seen[key][1] == 4                 # four repeats counted, not written
    agents._tamper_seen[key][0] -= agents.TAMPER_REPEAT_WINDOW + 1   # the hour has passed
    hb(client, protection=weak)
    entries = [e for e in st.audit_entries(50, None, "agent.tamper") if e["detail"]["kind"] == "protection_weakened"]
    assert len(entries) == 2 and entries[0]["detail"]["repeats_since_last_entry"] == 4
    # the same words in another order are the same event (older agents list them in random order)
    hb(client, tamper=[{"kind": "protection_weakened", "detail": "re-applying protection: b_protected,a_protected"}])
    hb(client, tamper=[{"kind": "protection_weakened", "detail": "re-applying protection: a_protected,b_protected"}])
    reapply = [e for e in st.audit_entries(50, None, "agent.tamper") if "re-applying" in e["detail"].get("detail", "")]
    assert len(reapply) == 1
    # a different kind is never hidden by the grouping
    hb(client, tamper=[{"kind": "bad_code", "detail": "uninstall attempted"}])
    assert any(e["detail"]["kind"] == "bad_code" for e in st.audit_entries(50, None, "agent.tamper"))


def test_two_person_approval_and_signed_code(client, app):
    hb(client)
    assert client.post(f"/api/agents/{AID}/requests", headers=H("sam"),
                       json={"action": "uninstall", "reason": "short"}).status_code == 400
    assert client.post(f"/api/agents/{AID}/requests", headers=H("sam"),
                       json={"action": "format", "reason": "CHG-1234 decommission laptop"}).status_code == 400
    assert client.post(f"/api/agents/{AID}/requests", headers=H("ana"),
                       json={"action": "uninstall", "reason": "CHG-1234 decommission laptop"}).status_code == 403
    rid = client.post(f"/api/agents/{AID}/requests", headers=H("sam"),
                      json={"action": "uninstall", "reason": "CHG-1234 decommission laptop"}).json["id"]
    r = client.post(f"/api/agent-requests/{rid}/decision", headers=H("sam"), json={"approve": True})
    assert r.status_code == 400 and "two-person" in r.json["error"]
    r = client.post(f"/api/agent-requests/{rid}/decision", headers=H("uma"), json={"approve": True})
    assert r.status_code == 200, r.json
    code = r.json["code"]
    pub = client.post("/api/agent/heartbeat", headers=H("svc"), json={"agent_id": AID, "host": "WS-ERIN"}).json
    p = verify_code(code, pub["uninstall_public_key"])
    assert p["agent_id"] == AID and p["host"] == "WS-ERIN" and p["action"] == "uninstall" and p["by"] == "uma"
    assert p["exp"] - time.time() > 55 * 60
    assert client.post(f"/api/agent-requests/{rid}/decision", headers=H("uma"), json={"approve": True}).status_code == 400
    # the code itself is never written to the audit log
    assert code not in json.dumps(app.config["STORE"].audit_entries(100))
    # agent reports the authorized uninstall -> request used, agent retired, further heartbeats refused
    hb(client, tamper=[{"kind": "uninstall_authorized", "request_id": rid}])
    a = client.get("/api/agents", headers=H("sam")).json["items"][0]
    assert a["status"] == "retired"
    assert hb(client).status_code == 400


def test_outcome_defaults_and_reporting(client, svc, P):
    from test_channels import lines
    from dlp.models import Channel
    ep = svc.ingest(Channel.ENDPOINT, lines("endpoint_events.jsonl", {"D-004"}), P("svc"))["incidents"][0]
    em = svc.ingest(Channel.EMAIL, __import__("test_channels").emails({"E-001"}), P("svc"))["incidents"][0]
    assert svc.store.get(ep)["outcome"] == "completed"          # agent sees the file after it was written
    e = svc.store.get(em)
    assert e["outcome"] == "not_verified" and "simulated" in e["outcome_detail"]
    r = client.post("/api/agent/outcome", headers=H("svc"), json={"incident": ep, "outcome": "removed_after_write",
                                                                  "detail": "quarantined"})
    assert r.status_code == 200 and r.json["outcome"] == "removed_after_write"
    assert client.post("/api/agent/outcome", headers=H("svc"), json={"incident": ep, "outcome": "vanished"}).status_code == 400
    assert client.post("/api/agent/outcome", headers=H("svc"), json={"incident": em, "outcome": "blocked"}).status_code == 404
    assert client.post("/api/agent/outcome", headers=H("ana"), json={"incident": ep, "outcome": "blocked"}).status_code == 403
    items = client.get("/api/incidents?outcome=removed_after_write", headers=H("ana")).json["items"]
    assert [i["id"] for i in items] == [ep]


def test_outcome_stores_usb_justification(client, svc, P):
    from test_channels import lines
    from dlp.models import Channel
    ep = svc.ingest(Channel.ENDPOINT, lines("endpoint_events.jsonl", {"D-004"}), P("svc"))["incidents"][0]
    r = client.post("/api/agent/outcome", headers=H("svc"),
                    json={"incident": ep, "outcome": "allowed_override",
                          "detail": "user kept the file after justify",
                          "justification": "customer refund ticket RF-2211 approved by team lead"})
    assert r.status_code == 200 and r.json["outcome"] == "allowed_override"
    assert r.json["summary"]["attributes"]["justification"] == "customer refund ticket RF-2211 approved by team lead"


def test_reject_request(client):
    hb(client)
    rid = client.post(f"/api/agents/{AID}/requests", headers=H("sam"),
                      json={"action": "stop", "reason": "CHG-77 driver troubleshooting"}).json["id"]
    r = client.post(f"/api/agent-requests/{rid}/decision", headers=H("uma"), json={"approve": False})
    assert r.json["status"] == "rejected" and "code" not in r.json


def test_silent_agent_opens_coverage_gap(client, app):
    hb(client)
    old = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - STALE_AFTER_SECONDS - 60))
    app.config["DB"].execute("UPDATE agents SET last_seen = ? WHERE agent_id = ?", (old, AID))
    lst = client.get("/api/agents", headers=H("sam")).json
    assert lst["summary"]["stale"] == 1
    gaps = app.config["STORE"].gaps()
    assert any(g["connector"] == f"agent:{AID}" and not g["resolved_at"] for g in gaps)
    hb(client)
    assert all(g["resolved_at"] for g in app.config["STORE"].gaps() if g["connector"] == f"agent:{AID}")


def test_maintenance_detects_silent_device_beyond_inventory_limit(client, app):
    db = app.config["DB"]
    db.execute("WITH RECURSIVE fleet(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM fleet WHERE n<5000) "
               "INSERT INTO agents(agent_id,host,first_seen,last_seen,status) "
               "SELECT 'seed-' || CAST(n AS TEXT),'A',?,?, 'retired' FROM fleet",
               ("2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00"))
    assert hb(client).status_code == 200
    db.execute("UPDATE agents SET last_seen=? WHERE agent_id=?", ("2020-01-01T00:00:00+00:00", AID))
    for _ in range(2):
        response = client.post("/api/admin/maintenance", headers=H("sam"))
        assert response.status_code == 200
        assert response.json["stale_agents"] == ["WS-ERIN"]
    def reported_gaps():
        health = client.get("/api/health", headers=H("ana"))
        assert health.status_code == 200
        return [g for g in health.json["gaps"] if g["connector"] == f"agent:{AID}"]

    gaps = reported_gaps()
    assert len(gaps) == 1 and gaps[0]["resolved_at"] is None
    assert hb(client).status_code == 200
    assert reported_gaps()[0]["resolved_at"]


@pytest.fixture(autouse=True)
def _add_user_admin(request):
    """tests above need a second approver with agent.approve (role user_admin)."""
    if "client" not in request.fixturenames:
        return
    app = request.getfixturevalue("app")
    from dlp.rbac import Principal, token_hash
    app.config["DIRECTORY"]._by_hash[token_hash("tok-uma")] = Principal("uma", ["user_admin"], [])


# ---------------------------------------------------------------------------- live run of the Go agent
GO = shutil.which("go") or "/usr/local/go/bin/go"


SIM_ONLY = ("these live runs use the Linux simulation layer; on Windows `dlp-agent install` is the real service "
            "installer (SCM, ACLs, registry) and must only run on a pilot VM")


@pytest.fixture(scope="module")
def agent_bin(tmp_path_factory):
    if not os.path.exists(GO):
        pytest.skip("Go toolchain not available")
    if sys.platform == "win32":
        pytest.skip(SIM_ONLY)
    out = tmp_path_factory.mktemp("bin") / "dlp-agent"
    subprocess.run([GO, "build", "-o", str(out), "."], cwd=ROOT / "agent", check=True, timeout=300,
                   env={**os.environ, "CGO_ENABLED": "0"})
    return out


class Switch:
    """WSGI middleware: lets the test take the DLP server 'offline' (503) to exercise the agent's spool."""
    def __init__(self, app):
        self.app, self.down = app, False

    def __call__(self, env, start):
        if self.down:
            start("503 Service Unavailable", [("Content-Type", "text/plain")])
            return [b"down"]
        return self.app(env, start)


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.rbac import token_hash
    from conftest import USERS
    tmp = tmp_path_factory.mktemp("live")
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}")} for n, r in {**USERS, "uma": ["user_admin"]}.items()}
    (tmp / "users.yaml").write_text(yaml.safe_dump({"users": users}))
    app = create_app(f"sqlite:///{tmp / 'live.sqlite3'}", tmp / "users.yaml", tmp / "data", dev_mode=True)
    sw = Switch(app.wsgi_app)
    app.wsgi_app = sw
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}", app, sw
    srv.shutdown()


class AgentHost:
    def __init__(self, binary, tmp, url, host, device, enforcement=False):
        self.bin, self.url = binary, url
        self.usb = tmp / "usb"
        self.usb.mkdir()
        (self.usb / ".dlp-device.json").write_text(json.dumps(device))
        self.data = tmp / "agentdata"
        self.env = {**os.environ, "DLPAGENT_DIR": str(self.data), "DLPAGENT_PROGDIR": str(tmp / "prog"),
                    "DLPAGENT_SIM_HOST": host, "DLPAGENT_SIM_USER": "erin@acme.example", "DLPAGENT_SIM_OS": "windows",
                    "DLPAGENT_SIM_DRIVES": str(self.usb)}
        args = ["install", "--server", url, "--token", "tok-svc", "--dev"] + (["--enforcement"] if enforcement else [])
        r = self.run(*args)
        assert r.returncode == 0, r.stderr
        cfg = json.loads((self.data / "config.json").read_text())
        cfg["heartbeat_seconds"] = 2               # fast heartbeats for the test
        (self.data / "config.json").write_text(json.dumps(cfg))
        self.cfg = cfg
        self.proc = None

    def run(self, *args, stdin=None, env=None):
        return subprocess.run([str(self.bin), *args], env={**self.env, **(env or {})}, input=stdin,
                              capture_output=True, text=True, timeout=60)

    def start(self):
        self.proc = subprocess.Popen([str(self.bin), "console"], env=self.env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, text=True)
        # files already on a stick when it is plugged in are baseline, not "copies": wait for the mount
        assert wait(lambda: "device connected" in self.log(), 15), self.log()
        time.sleep(0.5)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(10)

    def log(self):
        p = self.data / "agent.log"
        return p.read_text() if p.exists() else ""


def wait(fn, timeout=20.0, step=0.3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


UNAPPROVED = {"vid": "0781", "pid": "5567", "serial": "4C530001230817", "vendor": "SanDisk", "product": "Cruzer",
              "kind": "usb_mass_storage"}


def incidents_for(app, host):
    st = app.config["STORE"]
    return [st.get(i["id"]) for i in st.list_incidents(limit=200)["items"] if i["channel"] == "endpoint"]


def test_live_agent_monitor_tamper_and_approved_uninstall(agent_bin, live, tmp_path):
    url, app, sw = live
    ag = AgentHost(agent_bin, tmp_path, url, "WS-LIVE1", UNAPPROVED)
    st = app.config["STORE"]
    agents = app.config["AGENTS"]
    try:
        assert ag.cfg["uninstall_public_key"] == agents.config()["uninstall_public_key"]   # pinned at install
        assert ag.cfg["token_protected"] and "token" not in ag.cfg                  # token kept DPAPI-protected
        ag.start()
        # 1. a file with card numbers written to the (unapproved) USB drive -> incident on the server
        (ag.usb / "cards.csv").write_text("4111 1111 1111 1111\n5555-5555-5555-4444\n")
        inc = wait(lambda: [i for i in incidents_for(app, "WS-LIVE1") if "R-PCI-020" in [r["id"] for r in i["rules"]]])
        assert inc, ag.log()
        rules = {r["id"] for r in inc[0]["rules"]}
        assert {"R-PCI-001", "R-PCI-020"} <= rules and inc[0]["effective_action"] == "alert"
        assert "SIMULATED" in ag.log() and (ag.usb / "cards.csv").exists()        # monitor mode: file untouched
        # 2. the agent shows in the fleet with healthy protection
        a = wait(lambda: [x for x in agents.list() if x["host"] == "WS-LIVE1" and x["protection"].get("service_protected")], timeout=30)
        assert a and a[0]["version"] == "1.0.0"
        # 3. tamper: protection removed -> reported and re-applied
        (ag.data / ".protected").unlink()
        assert wait(lambda: any(e["detail"].get("kind") == "protection_weakened" and e["target"] == ag.cfg["agent_id"]
                                for e in st.audit_entries(200, None, "agent.tamper")), timeout=30)
        assert wait(lambda: (ag.data / ".protected").exists(), timeout=30)
        # 4. uninstall without a valid code is refused and reported
        r = ag.run("uninstall", stdin="not-a-code\n")
        assert r.returncode == 1 and "refused" in r.stderr
        assert wait(lambda: any(e["detail"].get("kind") == "bad_code" for e in st.audit_entries(200, None, "agent.tamper")))
        assert ag.proc.poll() is None                                              # still running
        # 5. two-person approval in the console -> signed code
        rq = agents.request(ag.cfg["agent_id"], "uninstall", "CHG-2001 laptop returned to IT", "sam")
        code = agents.decide(rq["id"], "uma", True)["code"]
        r = ag.run("stop", "--code", code)                                         # wrong action for this code
        assert r.returncode == 1 and "action uninstall" in r.stderr
        r = ag.run("uninstall", "--code", code)
        assert r.returncode == 0, r.stderr
        assert wait(lambda: ag.proc.poll() is not None, 10), "agent did not stop after approved uninstall"
        assert not ag.data.exists()
        row = app.config["DB"].execute("SELECT status FROM agent_requests WHERE id = ?", (rq["id"],))[0]
        assert row["status"] == "used"
        assert [x for x in agents.list() if x["agent_id"] == ag.cfg["agent_id"]][0]["status"] == "retired"
    finally:
        ag.stop()


def test_live_agent_offline_spool_and_enforcement(agent_bin, live, tmp_path):
    url, app, sw = live
    svc = app.config["SVC"]
    from dlp.models import Channel
    from dlp.rbac import Principal
    ag = AgentHost(agent_bin, tmp_path, url, "WS-LIVE2", {**UNAPPROVED, "serial": "SPOOL-TEST-1"}, enforcement=True)
    try:
        ag.start()
        # offline: events are spooled (encrypted on Windows) and replayed when the server is back
        sw.down = True
        (ag.usb / "ssn.txt").write_text("SSN 123-45-6789 and 987-65-4321, 078-05-1120")
        assert wait(lambda: list((ag.data / "spool").glob("*.evt")), 15), ag.log()
        sw.down = False
        assert wait(lambda: not list((ag.data / "spool").glob("*.evt")), 15), ag.log()
        assert "spool drain:" in ag.log() and "sent=0" not in ag.log().split("spool drain")[-1]
        # enforcement: endpoint channel switched to enforce through the two-person policy lifecycle
        v = svc.propose_channel_mode(Channel.ENDPOINT, "enforce", Principal("paul", ["policy_author"]), "CHG-9 pilot")
        svc.test_version(v, Principal("paul", ["policy_author"]))
        svc.approve(v, Principal("priya", ["policy_approver"]), "pilot approved")
        time.sleep(3)                                                               # next heartbeat picks up mode
        (ag.usb / "export.csv").write_text("card 4111111111111111\n")
        assert wait(lambda: (ag.usb / ("export.csv" + ".DLP-BLOCKED.txt")).exists(), 20), ag.log()
        assert not (ag.usb / "export.csv").exists()
        q = list((ag.data / "quarantine").glob("*export.csv"))
        assert q and "4111111111111111" in q[0].read_text()
        assert "QUARANTINED" in ag.log()
        # P0: the incident says honestly that the data reached the device and was removed afterwards
        st = app.config["STORE"]
        inc = wait(lambda: [st.get(i["id"]) for i in st.list_incidents(limit=50, outcome="removed_after_write")["items"]])
        assert inc and "post-write" in inc[0]["outcome_detail"]
    finally:
        ag.stop()
        v2 = svc.propose_channel_mode(Channel.ENDPOINT, "monitor", Principal("paul", ["policy_author"]), "back")
        svc.test_version(v2, Principal("paul", ["policy_author"]))
        svc.approve(v2, Principal("priya", ["policy_approver"]), "restore")


def test_live_agent_user_channels_print_coaching_and_offline_local_policy(agent_bin, live, tmp_path):
    """Enrolled agent: cloud-sync and network-share copies (user helper), print audit, USB warn coaching,
    and offline enforcement with the cached signed policy - each checked at the destination."""
    import yaml
    from dlp.rbac import Principal
    url, app, sw = live
    svc, st, agents = app.config["SVC"], app.config["STORE"], app.config["AGENTS"]
    raw = yaml.safe_load(st.active_policy()["yaml"])
    raw["channels"]["endpoint"]["mode"] = "enforce"
    raw["rules"].append({"id": "R-TEST-WARN", "name": "SSN to USB needs acknowledgement", "severity": "medium",
                         "action": "warn", "channels": ["endpoint"],
                         "when": {"identifiers": ["us_ssn"], "min_matches": 1, "event_types": ["file_copy"]},
                         "scope": {"users": ["erin@acme.example"], "devices": ["0781:5567:*"]}})
    v = svc.submit_draft(yaml.safe_dump(raw, sort_keys=False), Principal("paul", ["policy_author"]), "pilot")
    svc.test_version(v, Principal("paul", ["policy_author"]))
    svc.approve(v, Principal("priya", ["policy_approver"]), "ok")

    sync, biz, share, removed = (tmp_path / n for n in ("Dropbox", "OneDriveAcme", "share", "removed"))
    for d in (sync, biz, share):
        d.mkdir()
    jobs = tmp_path / "jobs.jsonl"
    tok = agents.create_enrollment_token("pilot", "finance-pcs", 1, 1, "sam")["token"]
    usb = tmp_path / "usb"
    usb.mkdir()
    (usb / ".dlp-device.json").write_text(json.dumps(UNAPPROVED))
    data = tmp_path / "agentdata"
    env = {**os.environ, "DLPAGENT_DIR": str(data), "DLPAGENT_PROGDIR": str(tmp_path / "prog"), "DLPAGENT_SIM_HOST": "WS-LIVE3",
           "DLPAGENT_SIM_USER": "erin@acme.example", "DLPAGENT_SIM_OS": "windows", "DLPAGENT_SIM_DRIVES": str(usb),
           "DLPAGENT_SIM_SYNC": f"{sync}=sync:dropbox,{biz}=sync:onedrive-business:acmecorp",
           "DLPAGENT_SIM_SHARES": f"{share}=fs-public.acme.example", "DLPAGENT_SIM_PRINT": str(jobs),
           "DLPAGENT_SIM_REMOVED": str(removed)}
    r = subprocess.run([str(agent_bin), "install", "--server", url, "--enroll-token", tok, "--dev", "--enforcement",
                        "--monitor-shares"], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    cfg = json.loads((data / "config.json").read_text())
    cfg["heartbeat_seconds"] = 2
    (data / "config.json").write_text(json.dumps(cfg))
    svc_proc = subprocess.Popen([str(agent_bin), "console"], env={**env, "DLPAGENT_SIM_ANSWER": "yes"},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    helper = subprocess.Popen([str(agent_bin), "user-helper"], env={**env, "DLPAGENT_SIM_ANSWER": "no"},
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log = lambda: (data / "agent.log").read_text() if (data / "agent.log").exists() else ""  # noqa: E731

    def incident(event_type, pred=lambda i: True):
        def f():
            out = [st.get(i["id"]) for i in st.list_incidents(limit=300)["items"] if i["event_type"] == event_type]
            return [i for i in out if i["summary"]["host"] == "WS-LIVE3" and pred(i)]
        return wait(f, 25)
    try:
        assert wait(lambda: "policy bundle serial" in log() and "device connected" in log(), 20), log()
        time.sleep(4)                                      # helper baselines its folders
        # personal cloud-sync folder: removed from the sync folder (data may already be uploaded - outcome says so)
        (sync / "customers.csv").write_text("4111 1111 1111 1111\n5555 5555 5555 4444\n")
        (biz / "budget.csv").write_text("4111 1111 1111 1111")           # corporate tenant: sanctioned
        inc = incident("cloud_sync_copy")
        assert inc and inc[0]["outcome"] == "removed_after_write" and "R-EP-025" in [x["id"] for x in inc[0]["rules"]]
        assert not (sync / "customers.csv").exists() and (sync / "customers.csv.DLP-BLOCKED.txt").exists()
        assert list(removed.glob("*customers.csv")) and (biz / "budget.csv").exists()
        assert inc[0]["summary"]["destinations"] == ["sync:dropbox"]
        # network share outside the approved shares: warn -> the user answered "No" -> moved back
        (share / "hr.txt").write_text("SSN 123-45-6789")
        inc = incident("network_share_copy")
        assert inc and inc[0]["outcome"] == "removed_after_write" and not (share / "hr.txt").exists()
        # print audit (metadata only)
        jobs.write_text(json.dumps({"ID": 7, "Printer": "Microsoft Print to PDF", "Document": "Q4 payroll.xlsx",
                                    "User": "erin", "Pages": 3, "Submitted": "20261126100000"}) + "\n")
        inc = incident("print_job")
        assert inc and inc[0]["destination"] == "microsoft print to pdf" and inc[0]["outcome"] == "completed"
        # USB warn: the user answered "Yes" -> file kept, recorded as an override
        (usb / "ssn.txt").write_text("SSN 123-45-6789")
        inc = incident("file_copy", lambda i: "R-TEST-WARN" in [x["id"] for x in i["rules"]])
        assert inc and wait(lambda: st.get(inc[0]["id"])["outcome"] == "allowed_override", 15)
        assert (usb / "ssn.txt").exists()
        # offline: the server is unreachable; the cached signed policy blocks the copy locally
        sw.down = True
        (usb / "offline-cards.csv").write_text("4111 1111 1111 1111")
        assert wait(lambda: not (usb / "offline-cards.csv").exists(), 20), log()
        assert (usb / "offline-cards.csv.DLP-BLOCKED.txt").exists()
        sw.down = False
        inc = incident("file_copy", lambda i: i["offline"])
        assert inc and inc[0]["outcome"] == "removed_after_write" and "cached" in inc[0]["outcome_detail"]
        a = [x for x in agents.list() if x["host"] == "WS-LIVE3"][0]
        assert a["auth_method"] == "device_credential" and a["policy_current"] and a["device_group"] == "finance-pcs"
        assert a["channels"]["cloud_sync"] and a["channels"]["user_helper_last_seen"]
    finally:
        for p in (svc_proc, helper):
            p.terminate()
            p.wait(10)
