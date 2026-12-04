"""Custom rules and policy load must work under threaded Flask (no signal.alarm)."""
from __future__ import annotations

import threading

from dlp import custom_rules as cr
from dlp.policy import Policy


def test_validate_pattern_from_worker_thread():
    err: list[Exception] = []

    def work():
        try:
            cr.validate_pattern(r"MY\d{2}[A-Z]{4}\d{12}")
        except Exception as ex:  # noqa: BLE001
            err.append(ex)

    t = threading.Thread(target=work)
    t.start()
    t.join(timeout=5)
    assert not err


def test_policy_active_with_regex_custom_rule_in_worker_thread(client, H):
    body = {
        "id": "CUST-THRD1",
        "name": "Thread regex",
        "rule_type": "regex",
        "severity": "low",
        "action": "alert",
        "channels": ["network"],
        "spec": {"pattern": r"THREADSAFE-\d+"},
    }
    r = client.post("/api/policy/custom-rules", json={**body, "attach": True, "comment": "thread"}, headers=H("paul"))
    assert r.status_code == 201, r.json
    v = r.json["draft_version"]
    assert client.post(f"/api/policy/versions/{v}/test", headers=H("paul")).status_code == 200
    assert client.post(f"/api/policy/versions/{v}/approve", json={"comment": "ok"}, headers=H("priya")).status_code == 200

    result: dict = {}
    err: list[Exception] = []

    def hit():
        try:
            r2 = client.get("/api/policy/active", headers=H("ana"))
            result["status"] = r2.status_code
            result["body"] = r2.get_json(silent=True)
        except Exception as ex:  # noqa: BLE001
            err.append(ex)

    t = threading.Thread(target=hit)
    t.start()
    t.join(timeout=30)
    assert not err
    assert result.get("status") == 200, result.get("body")


def test_merge_custom_rules_idempotent():
    raw = {
        "version": 1,
        "name": "t",
        "channels": {"network": {"mode": "monitor"}},
        "identifiers": {},
        "rules": [],
        "custom_rule_refs": ["CUST-IDEM1"],
    }
    rule = {
        "id": "CUST-IDEM1",
        "name": "idem",
        "rule_type": "keywords",
        "severity": "low",
        "action": "alert",
        "channels": ["network"],
        "spec": {"keywords": ["TOKEN"]},
        "enabled": True,
    }
    cr.merge_into_raw(raw, [rule])
    cr.merge_into_raw(raw, [rule])
    Policy.from_dict(raw, None)