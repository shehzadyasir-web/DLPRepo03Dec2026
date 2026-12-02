"""Ad-hoc 'test this sample' on the Policy page: same engine as dry-run, no incident created.

Synthetic data only (published test PAN 4111…)."""
from __future__ import annotations

import base64

from dlp.store import _SAD_TEXT


def post(client, H, who="paul", **body):
    return client.post("/api/policy/test-sample", headers=H(who), json=body)


def test_sample_text_matches_pan_and_shows_per_channel_downgrade(client, H, app):
    before = len(app.config["STORE"].list_incidents(limit=500)["items"])
    r = post(client, H, text="card 4111 1111 1111 1111", reason="synthetic classifier preview")
    assert r.status_code == 200, r.json
    body = r.json
    ids = {i["id"] for i in body["identifiers"]}
    assert "pci_card" in ids
    pan = next(i for i in body["identifiers"] if i["id"] == "pci_card")
    assert pan["count"] >= 1 and all("4111" in s or "*" in s or "•" in s or "1111" in s for s in pan["samples_redacted"])
    assert not any("4111111111111111" in s.replace(" ", "") for s in pan["samples_redacted"])
    ch = body["channels"]
    assert set(ch) == {"network", "email", "endpoint", "cloud"}
    for name, c in ch.items():
        assert "R-PCI-001" in [x["id"] for x in c["rules"]]
        assert c["desired_action"] == "block"
        assert c["effective_action"] == "alert"          # active policy is monitor
        assert c["mode"] == "monitor"
        assert c["downgrade"] and "monitor mode" in (c["downgrade"]["note"] or "")
        assert "allow" in c["supported_actions"] and "block" in c["supported_actions"]
        if name == "network":
            assert "quarantine" not in c["supported_actions"]   # CHANNEL_CAPABILITIES
    # nothing ingested
    assert len(app.config["STORE"].list_incidents(limit=500)["items"]) == before
    audit = [e for e in app.config["STORE"].audit_entries(50, None, "policy.test_sample")]
    assert audit and audit[0]["detail"]["reason"] == "synthetic classifier preview"
    blob = str(audit[0])
    assert "4111111111111111" not in blob.replace(" ", "")


def test_sample_file_and_sad_never_returned(client, H):
    raw = b"4111 1111 1111 1111\n"
    r = post(client, H, filename="cards.txt", file_b64=base64.b64encode(raw).decode(),
             reason="upload a synthetic txt")
    assert r.status_code == 200 and r.json["source"]["kind"] == "file" and r.json["source"]["filename"] == "cards.txt"
    assert "pci_card" in {i["id"] for i in r.json["identifiers"]}
    # a CVV next to a PAN is SAD; samples must not be the digits
    sad = post(client, H, text="4111 1111 1111 1111 cvv 123", reason="check SAD is not retained")
    assert sad.status_code == 200
    for i in sad.json["identifiers"]:
        if i.get("data_class") == "sad":
            assert i["samples_redacted"] == [_SAD_TEXT] or all("SAD" in s for s in i["samples_redacted"])


def test_sample_needs_permission_reason_and_rejects_both(client, H):
    assert post(client, H, who="ana", text="x", reason="synthetic classifier preview").status_code == 403
    assert post(client, H, text="x", reason="short").status_code == 400
    assert post(client, H, reason="synthetic classifier preview").status_code == 400
    both = post(client, H, text="hello", filename="a.txt", file_b64=base64.b64encode(b"hello").decode(),
                reason="synthetic classifier preview")
    assert both.status_code == 400


def test_health_coverage_chips_are_honest(client, H):
    h = client.get("/api/health", headers=H("sam")).json["coverage"]
    assert h["fail_open_misses"]["reported"] is True
    assert h["fail_open_misses"]["count"] == 0
    assert "inspection miss" in h["fail_open_misses"]["note"]
    assert h["unsigned_binaries"]["warning"] is True and h["unsigned_binaries"]["per_agent"] is False
    assert h["usb"]["enforcement"] == "removed_after_write"
    assert "policy_stale_agents" in h
