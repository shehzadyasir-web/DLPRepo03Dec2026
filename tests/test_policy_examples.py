"""Every example fragment in policies/examples merges into the default policy and loads in the real engine,
and the examples behave as documented on a synthetic event."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from dlp.models import Channel, ContentPart, DlpEvent
from dlp.policy import Engine, Policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = sorted((ROOT / "policies" / "examples").glob("*.yaml"))


def merged(path: Path) -> Policy:
    base = yaml.safe_load((ROOT / "policies" / "default.yaml").read_text())
    frag = yaml.safe_load(path.read_text())
    base["rules"] = [r for r in base["rules"] if r["id"] not in {x["id"] for x in frag.get("rules", [])}] + frag.get("rules", [])
    for k in ("evidence",):
        if k in frag:
            base[k] = frag[k]
    for ch, v in (frag.get("channels") or {}).items():
        base["channels"][ch] = {**base["channels"].get(ch, {}), **v}
    return Policy.from_dict(base, base_dir=ROOT / "policies")


def test_there_are_examples():
    assert len(EXAMPLES) >= 5


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.stem)
def test_example_loads(path):
    pol = merged(path)
    for r in (yaml.safe_load(path.read_text()).get("rules") or []):
        assert any(x.id == r["id"] for x in pol.rules)


def _ev(event_type, text, **attrs):
    return DlpEvent(Channel.ENDPOINT, "endpoint-agent", event_type, "2026-11-26T10:00:00Z", "erin@acme.example", [],
                    "WS-FIN-01", "chatgpt.com", ["chatgpt.com"], None, [ContentPart("p", text, len(text))],
                    attributes=attrs)


def test_examples_behave_as_documented():
    eng = Engine(merged(ROOT / "policies/examples/finance-pc-strict.yaml"))
    d = eng.evaluate(_ev("file_copy", "card 4111 1111 1111 1111", device_group="finance-pcs"))
    assert "R-FIN-101" in {r["id"] for r in d.matched_rules}
    d = eng.evaluate(_ev("file_copy", "card 4111 1111 1111 1111", device_group="hr-pcs"))
    assert "R-FIN-101" not in {r["id"] for r in d.matched_rules}
    eng = Engine(merged(ROOT / "policies/examples/ai-assistant-coaching.yaml"))
    mrz = "P<PAKKHAN<<ALI<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"
    d = eng.evaluate(_ev("ai_prompt", mrz))
    assert "R-AI-103" in {r["id"] for r in d.matched_rules} and d.action.value == "block"
    assert merged(ROOT / "policies/examples/full-content-evidence.yaml").evidence["full_content"]["enabled"] is True
    assert merged(ROOT / "policies/examples/fail-closed-cde.yaml").channels[Channel.ENDPOINT].failure_mode == "fail_closed"
