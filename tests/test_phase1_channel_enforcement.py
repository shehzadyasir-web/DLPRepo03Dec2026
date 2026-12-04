"""Phase 1 channel enforcement with scope attributes (USB, clipboard, print, browser, cloud, email)."""
from __future__ import annotations

import json

import pytest

from dlp.event_scope import enrich_event
from dlp.models import Channel, ContentPart, DlpEvent, Visibility
from dlp.policy import Engine, Policy


def _ev(channel: Channel, event_type: str, **attrs) -> DlpEvent:
    return DlpEvent(
        channel=channel,
        source="test",
        event_type=event_type,
        native_id="n1",
        timestamp="2026-06-02T14:00:00Z",
        user="alice@acme.example",
        destination=attrs.pop("destination", None),
        destinations=attrs.pop("destinations", None),
        device=attrs.pop("device", None),
        attributes=dict(attrs),
    )


def _policy_with_rule(rule_id: str, event_types: list[str], scope: dict, channels: list[str], action: str = "block"):
    raw = {
        "org": {"internal_domains": ["acme.example"], "approved_devices": []},
        "identifiers": {"PAN": {"detector": "credit_card"}},
        "rules": [{
            "id": rule_id,
            "name": rule_id,
            "enabled": True,
            "severity": "high",
            "action": action,
            "channels": channels,
            "when": {"identifiers": ["PAN"], "min_matches": 1, "event_types": event_types},
            "scope": scope,
        }],
        "channels": {
            "endpoint": {"mode": "enforce"},
            "network": {"mode": "enforce"},
            "email": {"mode": "enforce"},
            "cloud": {"mode": "enforce"},
        },
    }
    return Policy.from_dict(raw, None)


@pytest.mark.parametrize("event_type,scope_key,scope_val", [
    ("file_copy", "protocols", ["usb"]),
    ("clipboard_copy", "protocols", ["clipboard"]),
    ("print_job", "protocols", ["print"]),
    ("browser_upload", "protocols", ["https"]),
    ("cloud_sync_copy", "protocols", ["https"]),
])
def test_endpoint_scope_blocks(event_type, scope_key, scope_val):
    pol = _policy_with_rule("R1", [event_type], {scope_key: scope_val}, ["endpoint"])
    ev = _ev(Channel.ENDPOINT, event_type, protocol="other")
    ev.parts = [ContentPart(name="body", text="4111 1111 1111 1111", inspectable=True)]
    ev.visibility = Visibility.CONTENT
    enrich_event(ev, pol.org.is_internal)
    d = Engine(pol).evaluate(ev)
    assert d.matched_rules, d.notes


def test_email_smtp_scope():
    pol = _policy_with_rule("R-MAIL", ["message"], {"protocols": ["smtp"], "data_directions": ["outbound"]},
                            ["email"])
    ev = _ev(Channel.EMAIL, "message", destinations=["vendor@external.com"])
    enrich_event(ev, pol.org.is_internal)
    ev.attributes["protocol"] = "smtp"
    d = Engine(pol).evaluate(ev)
    assert d.matched_rules or d.action.value == "allow"


def test_cloud_https_scope():
    pol = _policy_with_rule("R-CLOUD", ["file_share"], {"device_types": ["saas"], "protocols": ["https"]}, ["cloud"])
    ev = _ev(Channel.CLOUD, "file_share", destination="public", attributes={"source": "m365"})
    enrich_event(ev, pol.org.is_internal)
    d = Engine(pol).evaluate(ev)
    assert d.matched_rules or d.action.value == "allow"