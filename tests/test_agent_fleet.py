"""Agent enrollment, per-device credentials, signed policy bundles, override codes, and the browser
native-messaging host - API tests on both databases plus live runs of the real Go binary."""
from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
import time

import pytest

from conftest import ROOT, auth as H
from dlp.agents import b64u_dec


def enroll(client, token, aid="ag-fleet0000000001", host="WS-FIN-01"):
    return client.post("/api/agent/enroll", json={"enrollment_token": token, "agent_id": aid, "host": host,
                                                  "os": "windows", "arch": "amd64", "version": "1.1.0"})


def new_token(client, uses=2, group="finance-pcs"):
    r = client.post("/api/agent-enrollment-tokens", headers=H("sam"),
                    json={"label": "Finance laptops", "device_group": group, "uses": uses, "days": 7})
    assert r.status_code == 200, r.json
    return r.json["token"]


def test_enrollment_issues_device_credential(client, app):
    assert client.post("/api/agent-enrollment-tokens", headers=H("ana"), json={"label": "x"}).status_code == 403
    tok = new_token(client, uses=1)
    assert tok.startswith("dlpe_")
    r = enroll(client, tok)
    assert r.status_code == 200
    cred = r.json["credential"]
    assert cred.startswith("dlpd_ag-fleet0000000001.") and r.json["device_group"] == "finance-pcs"
    assert enroll(client, tok, aid="ag-fleet0000000002", host="WS-2").status_code == 403   # used up
    assert enroll(client, "dlpe_bogus").status_code == 403
    # the credential works, is bound to its agent id and host, and is stored only as a hash
    dh = {"Authorization": f"Bearer {cred}"}
    ok = client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": "ag-fleet0000000001", "host": "WS-FIN-01"})
    assert ok.status_code == 200
    assert client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": "ag-other0000000001", "host": "WS-FIN-01"}).status_code == 400
    assert client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": "ag-fleet0000000001", "host": "WS-EVIL"}).status_code == 400
    assert cred.split(".", 1)[1] not in json.dumps(app.config["DB"].execute("SELECT * FROM agents"))
    assert client.get("/api/agents", headers=H("sam")).json["items"][0]["auth_method"] == "device_credential"
    # device credentials cannot read incidents or ingest other channels
    assert client.get("/api/incidents", headers=dh).status_code == 403
    assert client.post("/api/ingest/network", headers=dh, data="{}").status_code == 403


def test_device_ingest_stamped_with_enrolled_identity(client, svc):
    cred = enroll(client, new_token(client)).json["credential"]
    ev = {"type": "browser_upload", "id": "b-1", "ts": "2026-11-26T10:00:00Z", "user": "alice@acme.example",
          "host": "SPOOFED-HOST", "os": "windows", "destination": "paste.example", "file": "cards.csv",
          "content": "4111 1111 1111 1111", "outcome": "blocked"}
    r = client.post("/api/ingest/endpoint", headers={"Authorization": f"Bearer {cred}"}, data=json.dumps(ev))
    assert r.status_code == 200, r.json
    inc = svc.store.get(r.json["incidents"][0])
    assert inc["summary"]["host"] == "WS-FIN-01" and inc["outcome"] == "blocked"
    assert {"R-AI-022", "R-PCI-001"} <= {x["id"] for x in inc["rules"]}


def test_revoked_device_is_refused(client):
    cred = enroll(client, new_token(client)).json["credential"]
    assert client.post("/api/agents/ag-fleet0000000001/revoke", headers=H("sam"), json={"reason": "laptop stolen"}).status_code == 200
    r = client.post("/api/agent/heartbeat", headers={"Authorization": f"Bearer {cred}"},
                    json={"agent_id": "ag-fleet0000000001", "host": "WS-FIN-01"})
    assert r.status_code == 401


def test_signed_policy_bundle_and_staleness(client, app):
    cred = enroll(client, new_token(client)).json["credential"]
    dh = {"Authorization": f"Bearer {cred}"}
    r = client.get("/api/agent/policy", headers=dh).json
    prefix, p, sig = r["bundle"].split(".")
    pub = client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": "ag-fleet0000000001", "host": "WS-FIN-01"}).json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(b64u_dec(pub["uninstall_public_key"])).verify(b64u_dec(sig), f"{prefix}.{p}".encode())
    b = json.loads(b64u_dec(p))
    assert prefix == "DLPP1" and b["serial"] == r["serial"] == pub["policy_serial"] and b["device_group"] == "finance-pcs"
    ids = {x["id"] for x in b["rules"]}
    assert {"R-AI-022", "R-AI-023", "R-EP-025", "R-PCI-001"} <= ids and not ids & {"R-EMAIL-010", "R-CLOUD-014"}
    assert b["identifiers"]["pci_card"] == {"kind": "builtin", "detector": "credit_card", "allow_values": []}
    assert "chatgpt.com" in b["ai_domains"] and b["identifiers"]["customer_accounts"]["salt"]
    # inventory: an agent that reports an old serial long after activation is flagged and opens a gap
    client.post("/api/agent/heartbeat", headers=dh, json={"agent_id": "ag-fleet0000000001", "host": "WS-FIN-01",
                                                         "policy": {"serial": 1, "version": 0, "fetched_at": "x"}})
    app.config["DB"].execute("UPDATE policy_versions SET activated_at = ? WHERE status = 'active'", ("2026-01-01T00:00:00+00:00",))
    a = client.get("/api/agents", headers=H("sam")).json
    assert a["items"][0]["policy_stale"] and a["summary"]["policy_stale"] == 1
    assert any(g["connector"] == "agent-policy:ag-fleet0000000001" and not g["resolved_at"] for g in app.config["STORE"].gaps())


def test_override_codes(client, app):
    assert client.post("/api/agent-overrides", headers=H("ana"), json={}).status_code == 403
    r = client.post("/api/agent-overrides", headers=H("sam"), json={"user": "erin@acme.example", "minutes": 30,
                                                                    "reason": "CHG-77 send test file to vendor"})
    assert r.status_code == 200 and r.json["code"].startswith("DLPO1.")
    assert r.json["code"] not in json.dumps(app.config["STORE"].audit_entries(50))
    assert client.post("/api/agent-overrides", headers=H("sam"), json={"user": "erin@acme.example", "minutes": 30,
                                                                       "reason": "short"}).status_code == 400


def test_require_enrollment_refuses_shared_token_agents(client, app):
    app.config["SETTINGS"].agent_require_enrollment = True
    try:
        r = client.post("/api/agent/heartbeat", headers={**H("svc"), "User-Agent": "dlp-agent/1.1.0"},
                        json={"agent_id": "ag-legacy000000001", "host": "WS-X"})
        assert r.status_code == 403 and "enrolled" in r.json["error"]
    finally:
        app.config["SETTINGS"].agent_require_enrollment = False


# ---------------------------------------------------------------------------- native host (real binary)
def nm_call(proc, msg):
    raw = json.dumps(msg).encode()
    proc.stdin.write(struct.pack("<I", len(raw)) + raw)
    proc.stdin.flush()
    n = struct.unpack("<I", proc.stdout.read(4))[0]
    return json.loads(proc.stdout.read(n))


@pytest.fixture
def published(tmp_path, client, app):
    """An enrolled agent's public policy copy, as the service publishes it for the per-user native host."""
    from test_agent import GO
    if not os.path.exists(GO):
        pytest.skip("Go toolchain not available")
    binp = tmp_path / "dlp-agent"
    subprocess.run([GO, "build", "-o", str(binp), "."], cwd=ROOT / "agent", check=True, timeout=300,
                   env={**os.environ, "CGO_ENABLED": "0"})
    data = tmp_path / "DLPAgent"           # Windows build: dataDir() = %PROGRAMDATA%\DLPAgent (see sim_env)
    (data / "public" / "inbox").mkdir(parents=True)
    agents = app.config["AGENTS"]
    from dlp.agents import public_key_b64
    (data / "public" / "signing.pub").write_text(public_key_b64(agents.key))
    return binp, data, agents


def sim_env(data, **kw):
    """Point the agent at the test data dir: DLPAGENT_DIR (simulation layer) and PROGRAMDATA (Windows build)."""
    return {**os.environ, "DLPAGENT_DIR": str(data), "PROGRAMDATA": str(data.parent), **kw}


def set_enforce(app):
    from dlp.models import Channel
    from dlp.rbac import Principal
    svc = app.config["SVC"]
    v = svc.propose_channel_mode(Channel.ENDPOINT, "enforce", Principal("paul", ["policy_author"]), "pilot")
    svc.test_version(v, Principal("paul", ["policy_author"]))
    svc.approve(v, Principal("priya", ["policy_approver"]), "ok")


def test_native_host_verdicts_and_outcomes(published, app):
    binp, data, agents = published
    set_enforce(app)
    (data / "public" / "policy.bundle").write_text(agents.policy_bundle(None)["bundle"])
    env = sim_env(data, DLPAGENT_SIM_USER="erin@acme.example")
    p = subprocess.Popen([str(binp), "chrome-extension://jpbjegpdecdohhieemblalljadododbl/"], env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert nm_call(p, {"type": "ping", "id": "1"})["ok"]
        r = nm_call(p, {"type": "inspect", "id": "a", "kind": "ai_prompt", "url": "https://chatgpt.com/c/1",
                        "text": "summarise: card 4111 1111 1111 1111 exp 12/28"})
        assert r["verdict"] == "block" and {"R-AI-022", "R-PCI-001"} <= {x["id"] for x in r["rules"]}
        assert not nm_call(p, {"type": "outcome", "id": "a", "outcome": "allowed_override"})["ok"]   # no override for block
        assert nm_call(p, {"type": "outcome", "id": "a", "outcome": "blocked"})["ok"]
        r = nm_call(p, {"type": "inspect", "id": "b", "kind": "ai_prompt", "url": "https://claude.ai/new",
                        "text": "Draft for Project Falcon: STRICTLY CONFIDENTIAL roadmap"})
        assert r["verdict"] == "justify"
        assert not nm_call(p, {"type": "outcome", "id": "b", "outcome": "allowed_override", "justification": "ok"})["ok"]
        assert nm_call(p, {"type": "outcome", "id": "b", "outcome": "allowed_override",
                           "justification": "approved by legal for summarisation"})["ok"]
        r = nm_call(p, {"type": "inspect", "id": "c", "kind": "browser_upload", "url": "https://intranet.acme.example/x",
                        "file_name": "c.csv", "file_b64": base64.b64encode(b"4111 1111 1111 1111").decode()})
        assert r["verdict"] == "allow"                     # internal site: external_only rules do not apply
        r = nm_call(p, {"type": "inspect", "id": "d", "kind": "browser_upload", "url": "https://wetransfer.com/",
                        "file_name": "notes.txt", "file_b64": base64.b64encode(b"meeting at 10").decode()})
        assert r["verdict"] == "allow" and not r.get("rules")
        # text typed into an ordinary web form (not pasted): checked at submit like a paste
        r = nm_call(p, {"type": "inspect", "id": "e", "kind": "browser_form", "url": "https://dlptest.example/post",
                        "text": "Visa – ادائیگی کی تفصیلات برائے خریداری، order: 4111 1111 1111 1111"})
        assert r["verdict"] == "block" and "R-AI-022" in {x["id"] for x in r["rules"]}
        assert nm_call(p, {"type": "outcome", "id": "e", "outcome": "blocked"})["ok"]
        r = nm_call(p, {"type": "inspect", "id": "f", "kind": "browser_form", "url": "https://dlptest.example/post",
                        "text": "Meeting moved to 3pm"})
        assert r["verdict"] == "allow" and not r.get("rules")
    finally:
        p.stdin.close()
        p.wait(10)
    evs = [json.loads(f.read_text()) for f in sorted((data / "public" / "inbox").glob("*.evt"))]
    assert [(e["type"], e["outcome"]) for e in evs] == [("ai_prompt", "blocked"), ("ai_prompt", "allowed_override"),
                                                        ("browser_form", "blocked")]
    assert evs[2]["destination"] == "dlptest.example"
    assert evs[1]["justification"] == "approved by legal for summarisation" and evs[0]["destination"] == "chatgpt.com"


def test_native_host_inspection_missed_timeout(published, app):
    binp, data, agents = published
    (data / "public" / "policy.bundle").write_text(agents.policy_bundle(None)["bundle"])
    env = sim_env(data, DLPAGENT_SIM_USER="erin@acme.example")
    p = subprocess.Popen([str(binp), "chrome-extension://jpbjegpdecdohhieemblalljadododbl/"], env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        r = nm_call(p, {"type": "missed", "id": "m", "kind": "browser_paste", "url": "https://claude.ai/new",
                        "detail": "host_timeout"})
        assert r["ok"]
    finally:
        p.stdin.close()
        p.wait(10)
    evs = [json.loads(f.read_text()) for f in (data / "public" / "inbox").glob("*.evt")
           if json.loads(f.read_text()).get("type") != "component_seen"]
    assert len(evs) == 1 and evs[0]["type"] == "inspection_missed"
    assert evs[0]["miss_reason"] == "host_timeout" and evs[0]["missed_kind"] == "browser_paste"
    assert evs[0]["destination"] == "claude.ai"


def activate(app, mutate):
    import yaml
    from dlp.rbac import Principal
    svc = app.config["SVC"]
    raw = yaml.safe_load(app.config["STORE"].active_policy()["yaml"])
    mutate(raw)
    v = svc.submit_draft(yaml.safe_dump(raw, sort_keys=False), Principal("paul", ["policy_author"]), "test change")
    svc.test_version(v, Principal("paul", ["policy_author"]))
    svc.approve(v, Principal("priya", ["policy_approver"]), "ok")


def test_native_host_override_code_and_tampered_bundle(published, app):
    if sys.platform == "win32":
        pytest.skip("codes are issued for the simulated user erin@; on Windows the agent uses the real logon user "
                    "(override codes on Windows: tests/test_clipboard_channel.py::test_live_override_code_dialog)")
    binp, data, agents = published

    def mutate(raw):
        raw["channels"]["endpoint"]["mode"] = "enforce"
        for r in raw["rules"]:
            if r["id"] in ("R-AI-022", "R-PCI-001"):
                r["action"] = "block_override"
    activate(app, mutate)
    (data / "public" / "policy.bundle").write_text(agents.policy_bundle(None)["bundle"])
    env = {**os.environ, "DLPAGENT_DIR": str(data), "DLPAGENT_SIM_USER": "erin@acme.example", "DLPAGENT_SIM_HOST": "WS-ERIN"}
    code = agents.issue_override("erin@acme.example", 30, "CHG-1 vendor needs test cards", "uma")["code"]
    other = agents.issue_override("bob@acme.example", 30, "CHG-1 vendor needs test cards", "uma")["code"]
    elsewhere = agents.issue_override("erin@acme.example", 30, "CHG-1 vendor needs test cards", "uma", host="WS-BOB")["code"]
    p = subprocess.Popen([str(binp), "chrome-extension://x/"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        r = nm_call(p, {"type": "inspect", "id": "o", "kind": "browser_upload", "url": "https://paste.example/",
                        "file_name": "cards.txt", "file_b64": base64.b64encode(b"4111 1111 1111 1111").decode()})
        assert r["verdict"] == "block_override"
        for bad, why in ((other, "another user"), (elsewhere, "another computer"), ("DLPO1.x.y", "not valid"), ("", "IT")):
            res = nm_call(p, {"type": "outcome", "id": "o", "outcome": "allowed_override", "override_code": bad})
            assert not res["ok"] and why in res["error"], (why, res)
        assert nm_call(p, {"type": "outcome", "id": "o", "outcome": "allowed_override", "override_code": code})["ok"]
    finally:
        p.stdin.close()
        p.wait(10)
    ev = json.loads(next((data / "public" / "inbox").glob("*.evt")).read_text())
    assert ev["outcome"] == "allowed_override" and ev["justification"].startswith("IT override code ")
    # tampered bundle: the signature check fails, so the host has no policy and says why (fails open)
    parts = agents.policy_bundle(None)["bundle"].split(".")
    payload = json.loads(b64u_dec(parts[1]))
    payload["endpoint_mode"] = "monitor"
    from dlp.agents import b64u
    (data / "public" / "policy.bundle").write_text(f"{parts[0]}.{b64u(json.dumps(payload).encode())}.{parts[2]}")
    p = subprocess.Popen([str(binp), "chrome-extension://x/"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        r = nm_call(p, {"type": "ping", "id": "1"})
        assert not r["ok"] and "signature" in r["error"]
    finally:
        p.stdin.close()
        p.wait(10)
