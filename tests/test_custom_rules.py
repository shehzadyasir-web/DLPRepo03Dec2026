"""Custom admin rules: validation, sample test, policy merge."""
from __future__ import annotations

import pytest

from dlp import custom_rules
from dlp.policy import Policy


def test_pattern_rejects_redos():
    with pytest.raises(Exception, match="unsafe|ReDoS|alternation"):
        custom_rules.validate_pattern(r"(a+)+$")


def test_keywords_rule_match():
    rule = {
        "id": "CUST-TEST1",
        "name": "Secret project",
        "rule_type": "keywords",
        "severity": "medium",
        "action": "alert",
        "channels": ["email"],
        "spec": {"keywords": ["Project Falcon"]},
    }
    out = custom_rules.test_rule(rule, "This mentions Project Falcon in email.")
    assert out["matched"] is True
    assert out["count"] >= 1


def test_merge_into_policy_yaml():
    raw = {
        "version": 1,
        "name": "t",
        "org": {},
        "channels": {c: {"mode": "monitor", "failure_mode": "fail_open"} for c in ("network", "email", "endpoint", "cloud")},
        "identifiers": {"pci_card": {"detector": "credit_card"}},
        "rules": [],
    }
    raw["custom_rule_refs"] = ["CUST-ABC"]
    custom_rules.merge_into_raw(raw, [{
        "id": "CUST-ABC",
        "name": "Falcon",
        "enabled": True,
        "rule_type": "keywords",
        "severity": "low",
        "action": "alert",
        "channels": ["email"],
        "spec": {"keywords": ["Falcon"]},
    }])
    pol = Policy.from_dict(raw)
    assert any(r.id == "CUST-ABC" for r in pol.rules)