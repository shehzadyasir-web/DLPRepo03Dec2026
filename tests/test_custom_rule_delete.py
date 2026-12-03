"""Custom rule catalog delete: blocked when attached unless detach_policies."""
from __future__ import annotations


def test_delete_blocked_when_attached(client, H, svc, store):
    paul = H("paul")
    priya = H("priya")
    body = {
        "id": "CUST-DEL1",
        "name": "delete guard",
        "rule_type": "keywords",
        "severity": "low",
        "action": "alert",
        "channels": ["email"],
        "spec": {"keywords": ["GUARD-TOKEN"]},
        "attach": True,
        "comment": "attach for delete test",
    }
    r = client.post("/api/policy/custom-rules", json=body, headers=paul)
    assert r.status_code == 201
    draft_v = r.json["draft_version"]
    # approve draft (two-person)
    client.post(f"/api/policy/versions/{draft_v}/test", headers=paul)
    client.post(f"/api/policy/versions/{draft_v}/approve", json={"comment": "approve"}, headers=priya)

    r = client.delete("/api/policy/custom-rules/CUST-DEL1", headers=paul)
    assert r.status_code == 409
    assert r.json.get("policies")

    r = client.delete("/api/policy/custom-rules/CUST-DEL1?detach_policies=1", headers=paul)
    assert r.status_code == 200
    assert r.json.get("deleted") == "CUST-DEL1"