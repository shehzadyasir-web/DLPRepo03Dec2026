"""Phase 1 automated response webhook stubs."""
from __future__ import annotations

import json
from unittest import mock

from dlp.notify import Notifier


def test_ticket_webhook_on_high():
    calls = []

    def post(url, body):
        calls.append((url, body))

    n = Notifier({
        "DLP_TICKET_WEBHOOK_URL": "https://example.test/ticket",
        "DLP_DEV_MODE": "1",
    }, post=post)
    n.incident({
        "id": "INC-1", "severity": "high", "channel": "endpoint", "event_type": "ai_prompt",
        "user": "u@acme.example", "rules": [{"id": "R-AI-022", "name": "t"}], "summary": {},
        "desired_action": "block", "effective_action": "alert", "mode": "monitor", "status": "open",
    })
    n.flush(2)
    assert calls and calls[0][0] == "https://example.test/ticket"
    assert json.loads(json.dumps(calls[0][1]))["type"] == "dlp_ticket_stub"


def test_isolate_webhook_on_critical_block():
    calls = []

    def post(url, body):
        calls.append(body)

    n = Notifier({
        "DLP_ISOLATE_WEBHOOK_URL": "https://example.test/isolate",
        "DLP_DEV_MODE": "1",
    }, post=post)
    n.incident({
        "id": "INC-2", "severity": "critical", "channel": "endpoint", "event_type": "file_copy",
        "user": "u@acme.example", "rules": [{"id": "R-USB", "name": "t"}], "summary": {"host": "PC01"},
        "desired_action": "block", "effective_action": "block", "mode": "enforce", "status": "open",
    })
    n.flush(2)
    assert any(c.get("type") == "dlp_isolate_stub" for c in calls)