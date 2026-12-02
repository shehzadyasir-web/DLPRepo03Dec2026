"""Full-content evidence: off by default; when enabled by policy it is encrypted, size-capped, PCI-safe (no SAD,
PANs truncated), readable only with evidence.content + reason, audited, and deleted after its own retention."""
from __future__ import annotations

import datetime as dt
import json

import pytest

from conftest import auth as H
from test_agent_fleet import activate

TEXT = "Refund list\ncustomer Ali Raza card 4111 1111 1111 1111 cnic 35202-1234567-1\nplease process today"


def upload(client, eid, content=TEXT, dest="paste.example"):
    ev = {"type": "browser_upload", "id": eid, "ts": "2026-11-26T10:00:00Z", "user": "alice@acme.example",
          "host": "WS-FIN-01", "os": "windows", "destination": dest, "file": "refunds.txt", "content": content}
    r = client.post("/api/ingest/endpoint", headers=H("svc"), data=json.dumps(ev))
    assert r.status_code == 200 and r.json["incidents"], r.json
    return r.json["incidents"][0]


def enable(app, **kw):
    def m(raw):
        raw["evidence"] = {"full_content": {"enabled": True, "channels": ["endpoint"], "min_severity": "low",
                                            "days": 30, "max_bytes": 100000, **kw}}
    activate(app, m)


def test_off_by_default(client, app):
    iid = upload(client, "c-off")
    assert client.get(f"/api/incidents/{iid}", headers=H("ivy")).json["content"] is None
    r = client.post(f"/api/incidents/{iid}/content", headers=H("ivy"), json={"reason": "INC-1 investigation"})
    assert r.status_code == 404


def test_capture_access_control_masking_audit_and_expiry(client, app):
    enable(app)
    iid = upload(client, "c-on")
    inc = client.get(f"/api/incidents/{iid}", headers=H("ana")).json
    assert inc["content"]["bytes"] > 0 and "4111" not in json.dumps(inc)            # metadata only in the incident
    raw = app.config["DB"].execute("SELECT content_enc FROM incident_content")[0]["content_enc"]
    assert "35202" not in raw and "Refund" not in raw                                  # encrypted at rest
    assert client.post(f"/api/incidents/{iid}/content", headers=H("ana"), json={"reason": "curious about it"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/content", headers=H("sam"), json={"reason": "admin is not enough"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/content", headers=H("ivy"), json={"reason": "short"}).status_code == 400
    r = client.post(f"/api/incidents/{iid}/content", headers=H("ivy"), json={"reason": "INC-2231 refund leak review"})
    assert r.status_code == 200
    text = r.json["parts"][0]["text"]
    assert "35202-1234567-1" in text and "please process today" in text
    assert "4111 1111 1111 1111" not in text and "1111" in text                       # PAN reduced to BIN+last4
    views = app.config["STORE"].audit_entries(action="evidence.content_view")
    assert views[0]["actor"] == "ivy" and views[0]["detail"]["reason"] == "INC-2231 refund leak review"
    st = app.config["STORE"]
    assert st.purge_expired_content(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=29)) == 0
    assert st.purge_expired_content(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=31)) == 1
    assert client.get(f"/api/incidents/{iid}", headers=H("ivy")).json["content"] is None
    assert client.post(f"/api/incidents/{iid}/content", headers=H("ivy"), json={"reason": "INC-2231 second look"}).status_code == 404
    assert st.audit_entries(action="evidence.content_expired")


def test_sad_never_captured_and_size_cap_and_channel_filter(client, app):
    enable(app, max_bytes=1000)
    sad = upload(client, "c-sad", "swipe %B4111111111111111^SYNTH/TEST^2812101000000000? done")
    assert client.get(f"/api/incidents/{sad}", headers=H("ivy")).json["content"] is None
    big = upload(client, "c-big", TEXT + "\n" + "filler line with cnic 35202-1234567-1\n" * 200)
    info = client.get(f"/api/incidents/{big}", headers=H("ivy")).json["content"]
    assert info["truncated"] and info["bytes"] <= 1000
    enable(app, channels=["email"])
    other = upload(client, "c-chan")
    assert client.get(f"/api/incidents/{other}", headers=H("ivy")).json["content"] is None


def test_policy_validation(app):
    from dlp.policy import PolicyError
    for bad in ({"days": 400}, {"min_severity": "urgent"}, {"max_bytes": 10}):
        with pytest.raises(PolicyError):
            enable(app, **bad)
