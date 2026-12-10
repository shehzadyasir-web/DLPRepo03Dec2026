"""Regression tests for independent feature-test findings (feature-test-fixes branch)."""
from __future__ import annotations

import datetime as dt
import time

import pytest

from dlp import custom_rules, detectors, ueba
from dlp.demo_heartbeat import DemoHeartbeatService
from dlp.policy import PolicyError
from dlp.safe_regex import timed_findall
from tests.conftest import auth as H


def test_redos_alternation_overlap_rejected():
    with pytest.raises(PolicyError, match="alternation"):
        custom_rules.validate_pattern(r"(a|a)*$")


def test_redos_optional_alternation_quantifier_rejected():
    with pytest.raises(PolicyError, match="alternation|unsafe"):
        custom_rules.validate_pattern(r"(a|a?)+$")
    with pytest.raises(PolicyError, match="alternation|unsafe"):
        custom_rules.validate_pattern(r"(\w|\d)*$")
    with pytest.raises(PolicyError, match="alternation|unsafe"):
        custom_rules.validate_pattern(r"([a-z0-9]|\d)*$")


def test_redos_probe_does_not_block_healthz_thread(app, client):
    bad = {"id": "CUST-REDOS", "name": "x", "rule_type": "regex", "severity": "low", "action": "alert",
           "channels": ["email"], "spec": {"pattern": r"(a|a)*$"}}
    r = client.post("/api/policy/custom-rules/test", json={"rule": bad, "text": "a" * 30 + "!"}, headers=H("paul"))
    assert r.status_code == 400
    t0 = time.perf_counter()
    assert client.get("/healthz").status_code == 200
    assert time.perf_counter() - t0 < 1.0


def test_redos_timed_findall_rejects_unsafe_pattern():
    with pytest.raises(PolicyError, match="unsafe|alternation|timed out"):
        custom_rules.validate_pattern(r"(a+)+b")


def test_mykad_compact_valid():
    assert detectors.detect_my_mykad("MyKad holder 880101145566 end")


def test_github_token_detector():
    assert detectors.detect_github_token("token ghp_1234567890abcdefghijklmnopqrstuvwxyz1234")


def test_frank_ueba_activity_not_incidents(store, db):
    from dlp.dev_seed import seed_demo_frank_ueba_warmup

    seed_demo_frank_ueba_warmup(store)
    n_inc = db.execute("SELECT COUNT(*) AS n FROM incidents WHERE user_id = ?", ("frank@acme.example",))[0]["n"]
    n_act = db.execute("SELECT COUNT(*) AS n FROM ueba_daily_activity WHERE user_id = ?", ("frank@acme.example",))[0]["n"]
    assert n_inc == 0
    assert n_act >= 14
    bl = ueba.user_baselines(db)
    assert bl.get("frank@acme.example", {}).get("observed_days", 0) >= 3
    store.purge_expired()
    assert db.execute("SELECT COUNT(*) AS n FROM ueba_daily_activity WHERE user_id = ?", ("frank@acme.example",))[0]["n"] >= 14


def test_demo_heartbeat_keeps_fleet_fresh_except_stale(store, svc, tmp_path, monkeypatch):
    from dlp.agents import AgentService, summarize
    from dlp.dev_seed import seed_demo_agents, seed_demo_agent_silence_playbook

    monkeypatch.setenv("DLP_DEV_MODE", "1")
    agents = AgentService(store, tmp_path / "data", False, svc.policy_service)
    seed_demo_agents(agents)
    seed_demo_agent_silence_playbook(store, agents)
    hb = DemoHeartbeatService(agents, enabled=True)
    for _ in range(6):
        hb.tick()
    agents.check_stale()
    s = summarize(agents.list())
    assert s["stale"] == 1
    assert s["active"] - s["stale"] >= 10


def test_media_sanitization_cli_audited(store, svc, monkeypatch):
    from dlp.cli import main
    from dlp.media_sanitization import list_records

    monkeypatch.setattr("dlp.cli._service", lambda: (svc, store))
    db = store.db
    before = len(list_records(db))
    assert main(["media-sanitization", "add", "--asset-tag", "CLI-DISK-9", "--method", "clear", "--notes", "cli test"]) == 0
    assert len(list_records(db)) == before + 1
    rows = db.execute("SELECT action FROM audit_log WHERE action = ?", ("media.sanitization.create",))
    assert any(rows)


def test_compliance_pci_stable_30m_fake_clock(app, client, monkeypatch):
    from dlp.agents import summarize

    client.post("/api/dev/load-fixtures", headers=H("sam"))
    base = dt.datetime(2026, 12, 7, 12, 0, tzinfo=dt.timezone.utc)
    hb = app.config.get("DEMO_HEARTBEAT")
    agents = app.config["AGENTS"]

    monkeypatch.setenv("DLP_DEV_MODE", "1")
    if hb:
        hb._enabled = True  # noqa: SLF001 — test fake clock with demo heartbeats

    def tick_at(t: dt.datetime) -> None:
        iso = t.isoformat(timespec="seconds")
        monkeypatch.setattr("dlp.agents._now", lambda t=t: t)
        monkeypatch.setattr("dlp.agents.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.store.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.demo_heartbeat.utcnow", lambda iso=iso: iso)
        if hb:
            hb.tick()
        agents.check_stale()

    tick_at(base)
    pci_before = client.get("/api/compliance/pci", headers=H("sam")).json
    ctl_before = {c.get("requirement"): c.get("status") for c in pci_before.get("controls", [])}

    for mins in range(0, 36, 5):
        tick_at(base + dt.timedelta(minutes=mins))
        assert summarize(agents.list())["stale"] == 1
    pci_after = client.get("/api/compliance/pci", headers=H("sam")).json
    ctl_after = {c.get("requirement"): c.get("status") for c in pci_after.get("controls", [])}
    for req, st in ctl_before.items():
        assert ctl_after.get(req) == st, f"control {req} changed {st!r} -> {ctl_after.get(req)!r}"
    assert ctl_after.get("10.3.3") in ("PASS", "INFO"), f"10.3.3={ctl_after.get('10.3.3')}"


def test_media_sanitization_create_audited(app, client):
    c = client.post("/api/media-sanitization", headers=H("sam"), json={
        "asset_tag": "TEST-DISK-01", "method": "purge", "operator": "sam", "verifier": "aud",
        "sanitized_at": "2026-12-01T10:00:00+00:00", "notes": "pytest register",
    })
    assert c.status_code == 200
    audit = client.get("/api/audit?action=media.sanitization.create", headers=H("aud")).json
    entries = audit.get("entries", audit)
    assert any(e.get("action") == "media.sanitization.create" for e in entries)


def test_health_endpoint_connector_reflects_stale_ratio(app, db, client):
    stale_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=4)).isoformat().replace("+00:00", "Z")
    db.execute(
        "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) VALUES (?,?,?,?,?,?)",
        ("ep-h1", "H1", "active", stale_at, stale_at, "{}"),
    )
    db.execute(
        "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) VALUES (?,?,?,?,?,?)",
        ("ep-h2", "H2", "active", stale_at, stale_at, "{}"),
    )
    h = client.get("/api/health", headers=H("sam")).json
    ep = next(c for c in h["connectors"] if c["connector"] == "endpoint-agent")
    assert ep["available"] is False
    assert "stale" in ep["detail"]


def test_siem_aggregate_unhealthy_after_delivery_error(app):
    sf = app.config["SIEM_FORWARD"]
    from dlp.siem import config_store

    config_store.upsert_destination(
        app.config["DB"],
        "test-unhealthy",
        "test",
        {"transport": "file", "format": "json_ecs", "file_path": "/tmp/dlp-siem-test-unhealthy.jsonl", "filters": {}},
        enabled=True,
    )
    sf.reload()
    config_store.update_stats(app.config["DB"], "test-unhealthy", {
        "last_error_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "last_error": "connection refused",
    })
    st = sf.status()
    dest = next(d for d in st["destinations"] if d["id"] == "test-unhealthy")
    assert dest["healthy"] is False
    assert st["healthy"] is False