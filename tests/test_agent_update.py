"""Signed agent updates: staged rings, verified download and swap, automatic rollback, signed rollback release.

API tests run on the test database; the live test runs real Go binaries (three builds) against a live server:
the "service manager" here is the loop in Supervisor, which restarts the agent when it exits - the role the
Windows SCM failure actions play on a real endpoint (that part needs a real Windows endpoint to verify).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time

import pytest

from conftest import ROOT, auth as H
from test_agent import GO, Switch, live, wait  # noqa: F401  (module-scoped live server fixture)

ELF = b"\x7fELF" + b"\x00" * 60


def enroll(client, aid="ag-upd000000000001", host="WS-UPD-01"):
    tok = client.post("/api/agent-enrollment-tokens", headers=H("sam"), json={"label": "update ring tests", "uses": 5, "days": 7})
    assert tok.status_code == 200, tok.json
    tok = tok.json["token"]
    cred = client.post("/api/agent/enroll", json={"enrollment_token": tok, "agent_id": aid, "host": host,
                                                  "os": "windows", "arch": "amd64", "version": "1.0.0"}).json["credential"]
    return {"Authorization": f"Bearer {cred}"}


def hb(client, dh, aid="ag-upd000000000001", host="WS-UPD-01", **extra):
    r = client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": aid, "host": host, **extra})
    assert r.status_code == 200, r.json
    return r.json


def test_rings_promotion_and_signed_manifest(client, app):
    agents = app.config["AGENTS"]
    dh = enroll(client)
    assert hb(client, dh)["update_serial"] == 0
    rel = agents.publish_release("1.1.0", {"x64": ELF + b"v11", "x86": ELF + b"v11-32"}, "rel-eng", "first")
    assert rel["ring"] == "pilot" and rel["files"]["x64"]["sha256"] == hashlib.sha256(ELF + b"v11").hexdigest()
    assert hb(client, dh)["update_serial"] == 0                         # broad-ring device does not see pilot builds
    assert client.post("/api/agents/ag-upd000000000001/ring", headers=H("ana"), json={"ring": "pilot"}).status_code == 403
    assert client.post("/api/agents/ag-upd000000000001/ring", headers=H("sam"), json={"ring": "pilot"}).status_code == 200
    assert hb(client, dh)["update_serial"] == rel["serial"]
    offer = client.get("/api/agent/update", headers=dh).json
    prefix, p, sig = offer["manifest"].split(".")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from dlp.agents import b64u_dec
    pub = hb(client, dh)["uninstall_public_key"]
    Ed25519PublicKey.from_public_bytes(b64u_dec(pub)).verify(b64u_dec(sig), f"{prefix}.{p}".encode())
    m = json.loads(b64u_dec(p))
    assert m["serial"] == rel["serial"] and m["ring"] == "pilot" and m["files"]["x64"]["size"] == len(ELF) + 3
    b = client.get(f"/api/agent/update/{rel['serial']}/x64", headers=dh)
    assert b.status_code == 200 and b.data == ELF + b"v11"
    # binaries only for enrolled devices, only the offered release, never to console users
    assert client.get(f"/api/agent/update/{rel['serial']}/x64", headers=H("sam")).status_code in (403, 400)
    assert client.get("/api/agent/update/999/x64", headers=dh).status_code == 400
    # promotion is a second-role action with step-up, re-signs for the broad ring, and is audited
    assert client.post(f"/api/agent-releases/{rel['serial']}/promote", headers=H("ana")).status_code == 403
    own = agents.publish_release("1.1.1", {"x64": ELF}, "sam")
    assert "two-person" in client.post(f"/api/agent-releases/{own['serial']}/promote", headers=H("sam")).json["error"]
    r = client.post(f"/api/agent-releases/{rel['serial']}/promote", headers=H("sam"))
    assert r.status_code == 200 and r.json["ring"] == "broad"
    other = enroll(client, "ag-upd000000000002", "WS-UPD-02")
    assert hb(client, other, "ag-upd000000000002", "WS-UPD-02")["update_serial"] == rel["serial"]   # broad ring
    assert hb(client, dh)["update_serial"] == own["serial"]                     # pilot sees the newer pilot build
    assert app.config["STORE"].audit_entries(action="agent.release_promote")


def test_rollback_release_and_promotion_guard(client, app):
    agents = app.config["AGENTS"]
    dh = enroll(client)
    agents.set_ring("ag-upd000000000001", "pilot", "sam")
    r1 = agents.publish_release("1.1.0", {"x64": ELF + b"good"}, "rel-eng", ring="broad")
    r2 = agents.publish_release("1.2.0", {"x64": ELF + b"bad"}, "rel-eng")
    hb(client, dh, update={"serial": r2["serial"], "status": "rolled_back", "detail": "crash loop"})
    with pytest.raises(ValueError, match="rolled this release back"):
        agents.promote_release(r2["serial"], "uma")
    rb = client.post(f"/api/agent-releases/{r1['serial']}/rollback", headers=H("sam"), json={"ring": "broad"})
    assert rb.status_code == 200, rb.json
    rb = rb.json
    assert rb["serial"] > r2["serial"] and rb["version"] == "1.1.0" and rb["rollback"] and rb["rollback_of"] == r1["serial"]
    assert rb["files"] == r1["files"]
    lst = client.get("/api/agent-releases", headers=H("sam")).json["items"]
    assert [x["serial"] for x in lst][:3] == [rb["serial"], r2["serial"], r1["serial"]]
    assert lst[1]["agents"] == {"rolled_back": 1}
    with pytest.raises(ValueError):
        agents.publish_release("not-a-version", {"x64": ELF}, "x")
    with pytest.raises(ValueError):
        agents.publish_release("1.3.0", {"x64": b"#!/bin/sh\necho hi"}, "x")


def test_release_carries_native_clipguard_component(client, app):
    agents = app.config["AGENTS"]
    dh = enroll(client)
    agents.set_ring("ag-upd000000000001", "pilot", "sam")
    MZ = b"MZ" + b"\x00" * 60
    rel = agents.publish_release("1.3.0", {"x64": MZ + b"agent", "clipguard-x64": MZ + b"clip"}, "rel-eng")
    assert rel["files"]["clipguard-x64"]["sha256"] == hashlib.sha256(MZ + b"clip").hexdigest()
    from dlp.agents import b64u_dec
    m = json.loads(b64u_dec(client.get("/api/agent/update", headers=dh).json["manifest"].split(".")[1]))
    assert set(m["files"]) == {"x64", "clipguard-x64"}                     # covered by the same signature
    b = client.get(f"/api/agent/update/{rel['serial']}/clipguard-x64", headers=dh)
    assert b.status_code == 200 and b.data == MZ + b"clip"
    assert client.get(f"/api/agent/update/{rel['serial']}/clipguard-x86", headers=dh).status_code == 400
    assert client.get(f"/api/agent/update/{rel['serial']}/..%2fx64", headers=dh).status_code in (400, 404)
    # a fleet rollback re-publishes the component too
    rb = agents.rollback_release(rel["serial"], "uma")
    assert rb["files"] == rel["files"]
    with pytest.raises(ValueError, match="without a matching agent"):
        agents.publish_release("1.3.1", {"x86": MZ, "clipguard-x64": MZ}, "x")
    with pytest.raises(ValueError, match="agent binary"):
        agents.publish_release("1.3.1", {"clipguard-x64": MZ}, "x")
    with pytest.raises(ValueError):
        agents.publish_release("1.3.1", {"x64": MZ, "evil": MZ}, "x")


def test_arm64_release_uses_the_x64_clipguard(client, app):
    """Windows on ARM: an arm64 agent build is served by its own key; it shares the x64 native component."""
    agents = app.config["AGENTS"]
    dh = enroll(client)
    agents.set_ring("ag-upd000000000001", "pilot", "sam")
    MZ = b"MZ" + b"\x00" * 60
    rel = agents.publish_release("1.4.0", {"arm64": MZ + b"arm", "clipguard-x64": MZ + b"clip"}, "rel-eng")
    assert set(rel["files"]) == {"arm64", "clipguard-x64"}
    b = client.get(f"/api/agent/update/{rel['serial']}/arm64", headers=dh)
    assert b.status_code == 200 and b.data == MZ + b"arm"
    with pytest.raises(ValueError, match="without a matching agent"):
        agents.publish_release("1.4.1", {"arm64": MZ, "clipguard-x86": MZ}, "x")


# ---------------------------------------------------------------------------- live: real binaries, real swap
def build(tmp, version, broken=False):
    out = tmp / f"dlp-agent-{version}{'-broken' if broken else ''}"
    ld = f"-X main.Version={version}" + (" -X main.testBrokenBuild=1" if broken else "")
    subprocess.run([GO, "build", "-ldflags", ld, "-o", str(out), "."], cwd=ROOT / "agent", check=True, timeout=300,
                   env={**os.environ, "CGO_ENABLED": "0"})
    return out


class Supervisor:
    """Stands in for the Windows Service Control Manager: restarts the installed binary when it exits."""
    def __init__(self, exe, env):
        self.exe, self.env, self.exits, self.stop_flag = exe, env, [], False
        self.proc = None
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while not self.stop_flag and len(self.exits) < 12:
            self.proc = subprocess.Popen([str(self.exe), "console"], env=self.env, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            self.exits.append(self.proc.wait())
            time.sleep(0.3)

    def stop(self):
        self.stop_flag = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(10)
        self.t.join(15)


@pytest.mark.skipif(not os.path.exists(GO), reason="Go toolchain not available")
@pytest.mark.skipif(__import__("sys").platform == "win32", reason=__import__("test_agent").SIM_ONLY)
def test_live_update_swap_health_and_automatic_rollback(live, tmp_path):
    url, app, sw = live
    agents = app.config["AGENTS"]
    v10, v11, v12bad = build(tmp_path, "1.0.0"), build(tmp_path, "1.1.0"), build(tmp_path, "1.2.0", broken=True)
    prog, data = tmp_path / "prog", tmp_path / "agentdata"
    prog.mkdir()
    exe = prog / "dlp-agent"
    exe.write_bytes(v10.read_bytes())
    exe.chmod(0o755)
    tok = agents.create_enrollment_token("update pilot rollout", "it-pilot", 1, 1, "sam")["token"]
    env = {**os.environ, "DLPAGENT_DIR": str(data), "DLPAGENT_PROGDIR": str(prog), "DLPAGENT_SIM_HOST": "WS-UPD-LIVE",
           "DLPAGENT_SIM_USER": "erin@acme.example", "DLPAGENT_SIM_OS": "windows"}
    r = subprocess.run([str(exe), "install", "--server", url, "--enroll-token", tok, "--dev"], env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    cfg = json.loads((data / "config.json").read_text())
    cfg["heartbeat_seconds"] = 1
    (data / "config.json").write_text(json.dumps(cfg))
    aid = cfg["agent_id"]
    log = lambda: (data / "agent.log").read_text() if (data / "agent.log").exists() else ""  # noqa: E731
    row = lambda: app.config["DB"].execute("SELECT version, update_serial, update_status, update_detail FROM agents "  # noqa: E731
                                           "WHERE agent_id = ?", (aid,))[0]
    sup = Supervisor(exe, env)
    try:
        assert wait(lambda: row()["version"] == "1.0.0", 20), log()
        agents.set_ring(aid, "pilot", "sam")
        # 1) good release: downloaded, verified, swapped, restarted, healthy
        good = agents.publish_release("1.1.0", {"x64": v11.read_bytes(), "x86": v11.read_bytes()}, "rel-eng")
        assert wait(lambda: row()["version"] == "1.1.0" and row()["update_status"] == "healthy", 40), (row(), log())
        assert exe.read_bytes() == v11.read_bytes()
        assert (prog / "dlp-agent.prev").read_bytes() == v10.read_bytes()
        assert sup.exits[0] == 3                                       # clean "restart me" exit, not a crash
        assert row()["update_serial"] == good["serial"]
        # 2) broken release: crash loop -> agent restores 1.1.0 by itself and reports rolled_back
        bad = agents.publish_release("1.2.0", {"x64": v12bad.read_bytes()}, "rel-eng")
        assert wait(lambda: row()["update_status"] == "rolled_back" and row()["version"] == "1.1.0", 60), (row(), log())
        assert exe.read_bytes() == v11.read_bytes() and row()["update_serial"] == bad["serial"]
        assert "did not reach a healthy heartbeat" in row()["update_detail"]
        with pytest.raises(ValueError):
            agents.promote_release(bad["serial"], "uma")
        # 3) tampered binary on the server: size/hash mismatch is refused, nothing is swapped
        tampered = agents.publish_release("1.3.0", {"x64": v11.read_bytes()}, "rel-eng")
        (agents._release_dir(tampered["serial"]) / "dlp-agent-x64.exe").write_bytes(v12bad.read_bytes())
        assert wait(lambda: row()["update_status"] == "failed" and row()["update_serial"] == tampered["serial"], 30), row()
        assert "sha256" in row()["update_detail"] or "size" in row()["update_detail"]
        assert exe.read_bytes() == v11.read_bytes()
        assert wait(lambda: any(a["detail"].get("kind") == "update_rejected"
                                for a in app.config["STORE"].audit_entries(action="agent.tamper")), 15)
        # 4) signed rollback release: an older build under a newer serial is accepted
        rb = agents.publish_release("1.0.0", {"x64": v10.read_bytes()}, "uma", "roll fleet back", ring="broad",
                                    rollback_of=good["serial"])
        assert wait(lambda: row()["version"] == "1.0.0" and row()["update_status"] == "healthy"
                    and row()["update_serial"] == rb["serial"], 40), (row(), log())
        assert exe.read_bytes() == v10.read_bytes()
    finally:
        sup.stop()
    # the replay/downgrade guard: the agent never re-applies an older serial
    st = json.loads((data / "update.json").read_text())
    assert st["applied_serial"] == rb["serial"] and st.get("pending") is None
