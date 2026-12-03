"""Custom rules HTTP API (synthetic)."""
from __future__ import annotations


def test_custom_rules_crud_flow(client, H):
    auth_headers = H("paul")
    body = {
        "id": "CUST-E2E1",
        "name": "E2E keyword",
        "rule_type": "keywords",
        "severity": "low",
        "action": "alert",
        "channels": ["email"],
        "spec": {"keywords": ["SYNTH-TOKEN-XY"]},
    }
    r = client.post("/api/policy/custom-rules/test", json={"rule": body, "text": "SYNTH-TOKEN-XY here"}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json["matched"] is True
    r = client.post("/api/policy/custom-rules", json={**body, "attach": True, "comment": "e2e attach"}, headers=auth_headers)
    assert r.status_code == 201
    assert r.json.get("draft_version")
    r = client.get("/api/policy/custom-rules", headers=auth_headers)
    assert any(x["id"] == "CUST-E2E1" for x in r.json["items"])