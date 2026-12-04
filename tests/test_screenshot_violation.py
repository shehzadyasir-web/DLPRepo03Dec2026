"""Phase 2: violation screenshots (opt-in, encrypted, size-capped)."""
from __future__ import annotations

import base64
import json

import yaml

ROOT_POLICY = __import__("pathlib").Path(__file__).resolve().parents[1] / "policies" / "default.yaml"
TINY_PNG = base64.b64encode(
    bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
    )
).decode()


def _enable_screenshot(svc, P):
    base = yaml.safe_load(ROOT_POLICY.read_text())
    base["channels"]["endpoint"]["screenshot_on_violation"] = True
    v = svc.store.add_policy_version(yaml.safe_dump(base), P("sam").username, "screenshot test", status="draft")
    svc.store.activate_policy(v, P("sam").username)


def test_screenshot_stored_and_revealed(client, H, svc, P):
    _enable_screenshot(svc, P)
    ev = {
        "type": "violation_screenshot",
        "id": "vs-1",
        "ts": "2026-01-15T10:00:00Z",
        "user": "alice@acme.example",
        "host": "WS-1",
        "content": "leak 4111111111111111 on screen",
        "screenshot_b64": TINY_PNG,
    }
    r = client.post("/api/ingest/endpoint", headers=H("svc"), data=json.dumps(ev))
    assert r.status_code == 200 and r.json["incidents"]
    iid = r.json["incidents"][0]
    assert client.get(f"/api/incidents/{iid}", headers=H("ivy")).json.get("screenshot") is None
    row = svc.store.db.execute(
        "SELECT image_enc FROM incident_screenshots WHERE incident_seq = ?",
        (int(iid.rsplit("-", 1)[-1]),),
    )
    assert row and TINY_PNG not in row[0]["image_enc"]
    rev = client.post(
        f"/api/incidents/{iid}/screenshot",
        headers=H("ivy"),
        json={"reason": "investigate visual context"},
    )
    assert rev.status_code == 200 and rev.json["screenshot"]["mime"] == "image/png"
    audit = client.get("/api/audit?action=evidence.screenshot_reveal", headers=H("aud")).json["entries"]
    assert any(e["target"] == iid for e in audit)


def test_screenshot_off_by_default(svc, P):
    from dlp.models import Channel
    pol, _ = svc.policy_service.current()
    assert pol.channels[Channel.ENDPOINT].screenshot_on_violation is False