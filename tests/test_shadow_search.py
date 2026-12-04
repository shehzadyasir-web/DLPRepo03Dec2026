"""Phase 2: encrypted shadow copies and investigator search."""
from __future__ import annotations

import yaml

from dlp.models import Channel
from dlp.rbac import Principal

ROOT_POLICY = __import__("pathlib").Path(__file__).resolve().parents[1] / "policies" / "default.yaml"


def _policy_with_shadow_search(svc, actor: Principal):
    base = yaml.safe_load(ROOT_POLICY.read_text())
    base["search"] = {"enabled": True}
    base["channels"]["endpoint"]["shadow_copy_on_violation"] = True
    text = yaml.safe_dump(base)
    v = svc.store.add_policy_version(text, actor.username, "shadow+search test", status="draft")
    svc.store.activate_policy(v, actor.username)
    return v


def test_search_disabled_by_default(client, H, svc, P):
    assert client.get("/api/search?q=test", headers=H("ivy")).status_code == 403


def test_shadow_copy_encrypted_and_searchable(client, H, svc, P):
    _policy_with_shadow_search(svc, P("sam"))
    pan = "4111111111111111"
    ev = {"type": "browser_upload", "id": "sc-1", "ts": "2026-01-15T10:00:00Z", "user": "alice@acme.example",
          "host": "WS-FIN-01", "os": "windows", "destination": "paste.example", "file": "note.txt",
          "content": f"customer card {pan} please review"}
    import json
    r = client.post("/api/ingest/endpoint", headers=H("svc"), data=json.dumps(ev))
    assert r.status_code == 200
    iid = r.json["incidents"][0]
    seq = int(iid.split("-")[-1])
    row = svc.store.db.execute("SELECT content_enc FROM incident_shadow_copies WHERE incident_seq = ?", (seq,))
    assert row and row[0]["content_enc"] and pan not in row[0]["content_enc"]
    hits = client.get("/api/search?q=customer+card", headers=H("ivy")).json["hits"]
    assert any(h["incident_id"] == iid for h in hits)
    assert pan not in str(hits)


def test_shadow_off_in_default_policy(svc, P):
    pol, _ = svc.policy_service.current()
    assert pol.channels[Channel.ENDPOINT].shadow_copy_on_violation is False
    assert pol.search.get("enabled") is False