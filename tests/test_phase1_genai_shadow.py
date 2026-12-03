"""Phase 1: sanctioned vs shadow GenAI hosts."""
from __future__ import annotations

from conftest import POLICY
from dlp.models import Channel, ContentPart, DlpEvent, Visibility
from dlp.policy import Engine, Policy


def _ai_event(host: str) -> DlpEvent:
    return DlpEvent(
        Channel.ENDPOINT, "endpoint-agent", "ai_prompt", "2026-01-01T12:00:00Z", "alice@acme.example",
        [], "PC01", host, [host], None,
        [ContentPart("prompt", "hello", 5)], Visibility.CONTENT, 5, attributes={"url": f"https://{host}/c/1"},
    )


def test_shadow_ai_label_on_unsanctioned_host():
    pol = Policy.from_file(POLICY)
    ev = _ai_event("chatgpt.com")
    d = Engine(pol).evaluate(ev)
    assert any("shadow_ai" in (p.labels or []) for p in ev.parts)
    assert any(m["id"] == "R-AI-SHADOW" for m in d.matched_rules)


def test_sanctioned_copilot_skips_shadow_rule():
    pol = Policy.from_file(POLICY)
    ev = _ai_event("copilot.microsoft.com")
    d = Engine(pol).evaluate(ev)
    assert not any(m["id"] == "R-AI-SHADOW" for m in d.matched_rules)