"""Silent agent response workflow."""
from __future__ import annotations

from dlp import agent_silence


def test_silence_response_steps_close_gap(store, db):
    agent_silence.ensure_table(db)
    db.execute(
        "INSERT INTO agents(agent_id, host, status, first_seen, last_seen, protection) "
        "VALUES (?,?,?,?,?,?)",
        ("a1", "H1", "active", "2026-01-01T00:00:00Z", "2020-01-01T00:00:00Z", "{}"),
    )
    db.execute(
        "INSERT INTO coverage_gaps(ts, connector, channel, detail) VALUES (?,?,?,?)",
        ("2026-01-01T00:00:00Z", "agent:a1", "endpoint", "silent"),
    )
    opened = agent_silence.open_for_agent(db, "a1", "H1")
    rid = opened["id"]
    for step, note in (
        ("acknowledge", "On-call acknowledged the silence alert."),
        ("investigate", "Host confirmed offline; no signs of tampering."),
        ("resolve", "Reinstall ticket opened; monitoring continues."),
    ):
        agent_silence.complete_step(db, rid, step, "ops", note)
    assert agent_silence.documented_response_for_stale(db, "a1")
    gaps = store.gaps()
    assert any(g.get("connector") == "agent:a1" and g.get("resolved_at") for g in gaps)