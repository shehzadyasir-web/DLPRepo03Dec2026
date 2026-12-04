"""Phase 2 CASB public exposure scan (simulated)."""
from __future__ import annotations


def test_casb_scan_api(client, H):
    r = client.post("/api/casb/scan", headers=H("sam"))
    assert r.status_code == 200
    body = r.json
    assert body["mode"] == "simulated"
    assert body["count"] >= 1
    assert body["findings"][0]["exposure"] in ("public", "anyone")


def test_cloud_casb_fixture_hook(client, H):
    r = client.post("/api/ingest/cloud", headers=H("svc"), data="__casb_scan__")
    assert r.status_code == 200
    assert r.json["events"] >= 1