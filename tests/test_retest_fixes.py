"""Regression tests for independent retest of PR #26 (44f8316)."""
from __future__ import annotations

import datetime as dt

import pytest

from dlp import custom_rules, detectors
from dlp.policy import PolicyError
from tests.conftest import auth as H


def test_pci_1033_healthy_idle_outbox(app, db):
    siem_fwd = app.config["SIEM_FORWARD"]
    from dlp.siem import config_store, outbox

    config_store.upsert_destination(
        db,
        "retest-idle",
        "retest",
        {"transport": "file", "format": "json_ecs", "file_path": "/tmp/dlp-siem-retest-idle.jsonl", "filters": {}},
        enabled=True,
    )
    siem_fwd.reload()
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    config_store.update_stats(db, "retest-idle", {"last_success_at": now, "sent": 3})
    assert outbox.depth(db, "retest-idle") == 0
    st = siem_fwd.status()
    dest = next(d for d in st["destinations"] if d["id"] == "retest-idle")
    assert dest["healthy"] is True


def test_redos_fail_closed_on_timeout(monkeypatch):
    def boom(*_a, **_k):
        raise PolicyError("pattern evaluation timed out")

    monkeypatch.setattr("dlp.detectors._regex_findall", lambda *a, **k: boom())
    det = detectors.make_pattern_detector(r"abc")
    assert detectors._REGEX_TIMEOUT_HIT in det("needle")


def test_redos_validate_benign_patterns():
    custom_rules.validate_pattern(r"\b\d{4}-\d{4}\b")
    custom_rules.validate_pattern(r"(a|b|ab)*c")


def test_redos_rejects_aa_overlap():
    with pytest.raises(PolicyError):
        custom_rules.validate_pattern(r"(a|aa)*$")


def test_mykad_order_number_not_detected():
    assert not detectors.detect_my_mykad("Order number 201231011234")


def test_media_sanitization_auditor_denied(app, client):
    r = client.post("/api/media-sanitization", headers=H("aud"), json={
        "asset_tag": "X", "method": "purge", "operator": "aud",
    })
    assert r.status_code in (403, 401)


def test_media_sanitization_admin_audited(app, client):
    r = client.post("/api/media-sanitization", headers=H("sam"), json={
        "asset_tag": "RET-DISK-1", "method": "purge", "operator": "sam", "verifier": "aud",
        "sanitized_at": "2026-12-01T10:00:00+00:00",
    })
    assert r.status_code == 200
    audit = client.get("/api/audit?action=media.sanitization.create", headers=H("aud")).json
    entries = audit.get("entries", audit)
    assert any(e.get("action") == "media.sanitization.create" for e in entries)


def test_doc_fingerprint_partial_excerpt_matches():
    from dlp.doc_fingerprint import index_from_bytes, match_document

    body = b"x" * 5000 + b"MARKER" + b"y" * 5000
    idx = index_from_bytes(body)
    excerpt = body[0:6000].decode("ascii")
    assert match_document(excerpt, idx)


def test_content_detect_finds_github_token(client, app):
    tok = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
    r = client.post("/api/internal/content-detect", headers=H("svc"), json={"text": tok})
    assert r.status_code == 200
    assert "github_token" in r.json.get("identifiers", [])


def test_health_endpoint_degraded_at_partial_stale(app, db, client, store):
    from dlp.store import utcnow as _u

    fresh = _u()
    stale_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=4)).isoformat().replace("+00:00", "Z")
    for i in range(9):
        db.execute(
            "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) VALUES (?,?,?,?,?,?)",
            (f"ep-f{i}", f"H{i}", "active", fresh, fresh, '{"demo_fleet": false}'),
        )
    for i in range(1):
        db.execute(
            "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) VALUES (?,?,?,?,?,?)",
            (f"ep-s{i}", f"S{i}", "active", stale_at, stale_at, '{"demo_fleet": false}'),
        )
    h = client.get("/api/health", headers=H("sam")).json
    ep = next(c for c in h["connectors"] if c["connector"] == "endpoint-agent")
    assert ep.get("degraded") is True
    assert ep["available"] is True


def test_demo_heartbeat_skips_non_demo_agent(store, svc, tmp_path, monkeypatch):
    from dlp.agents import AgentService
    from dlp.demo_heartbeat import DemoHeartbeatService

    monkeypatch.setenv("DLP_DEV_MODE", "1")
    agents = AgentService(store, tmp_path / "d", False, svc.policy_service)
    real_at = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    agents.heartbeat({
        "agent_id": "real-001", "host": "REAL", "os": "linux", "arch": "amd64", "version": "1.0",
        "user": "u@x", "queue_depth": 0, "protection": {"service_protected": True},
        "run_mode": "installed-service", "policy": {"serial": 1, "version": "1", "fetched_at": real_at},
    }, "enroll")
    hb = DemoHeartbeatService(agents, enabled=True)
    assert hb.tick() == 0