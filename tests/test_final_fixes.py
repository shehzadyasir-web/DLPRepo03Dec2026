"""Regression tests for silence episodes, UEBA warm-up, and stale agent KPIs."""
from __future__ import annotations

import datetime as dt

from dlp import agent_silence, ueba
from dlp.agents import AgentService, count_heartbeat_stale, summarize
from dlp.dev_seed import seed_demo_agent_silence_playbook, seed_demo_frank_ueba_warmup
from tests.conftest import auth as H


def test_silence_episode_does_not_reopen_gap_while_documented(store, db, svc):
    agent_silence.ensure_table(db)
    stale_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=4)).isoformat().replace("+00:00", "Z")
    db.execute(
        "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) "
        "VALUES (?,?,?,?,?,?)",
        ("win-stale-010", "WS-STALE-10", "active", stale_at, stale_at, "{}"),
    )
    agents = AgentService(store, None, False, svc.policy_service)
    agents.check_stale()
    ep = agent_silence.episode_open(db, "win-stale-010")
    assert ep is not None
    review = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)).isoformat(timespec="seconds")
    agent_silence.document_episode(
        db,
        ep["id"],
        "accept_risk",
        "ops",
        "Contractor laptop offline during approved travel window.",
        owner="ops-lead",
        review_until=review,
        store=store,
    )
    for _ in range(3):
        agents.check_stale()
    open_gaps = [
        g for g in store.gaps()
        if g.get("connector") == "agent:win-stale-010" and not g.get("resolved_at")
    ]
    assert open_gaps == []
    assert agent_silence.documented_response_for_stale(db, "win-stale-010")


def test_frank_ueba_warmup_observed_days(store, db):
    n = seed_demo_frank_ueba_warmup(store)
    assert n >= 14
    bl = ueba.user_baselines(db)
    frank = bl.get("frank@acme.example", {})
    assert frank.get("observed_days", 0) >= 3


def test_stale_counts_consistent_across_health_and_agents(app, db):
    stale_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=4)).isoformat().replace("+00:00", "Z")
    db.execute(
        "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) "
        "VALUES (?,?,?,?,?,?)",
        ("a-stale-1", "H-STALE", "active", stale_at, stale_at, "{}"),
    )
    c = app.test_client()
    ag = c.get("/api/agents", headers=H("sam")).json
    hl = c.get("/api/health", headers=H("sam")).json
    items = ag["items"]
    summary = ag["summary"]
    cov_stale = hl["coverage"]["heartbeat_stale_agents"]
    assert cov_stale == summary["stale"]
    assert cov_stale == count_heartbeat_stale(items)
    assert cov_stale >= 1


def test_demo_silence_seed_survives_delayed_check_stale(store, svc, tmp_path):
    from dlp.dev_seed import seed_demo_agents

    agents = AgentService(store, tmp_path / "data", False, svc.policy_service)
    seed_demo_agents(agents)
    out = seed_demo_agent_silence_playbook(store, agents)
    assert out.get("episode_id")
    for _ in range(5):
        agents.check_stale()
    assert agent_silence.documented_response_for_stale(store.db, "win-stale-010")
    open_gaps = [
        g for g in store.gaps()
        if g.get("connector") == "agent:win-stale-010" and not g.get("resolved_at")
    ]
    assert not open_gaps