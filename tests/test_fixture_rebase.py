"""Fixture timestamp rebasing for dev console charts."""
from __future__ import annotations

from pathlib import Path

import pytest

from dlp.fixture_rebase import iter_rebased_timestamps, rebase_corpus
from dlp.fixtures import load_corpus

ROOT = Path(__file__).resolve().parents[1]


def test_rebase_spreads_events_across_many_days():
    items = load_corpus(ROOT / "fixtures")
    days = {ts[:10] for ts in iter_rebased_timestamps(items)}
    assert len(days) >= 20, f"expected >=20 distinct days, got {len(days)}: {sorted(days)[:5]}..."


def test_rebase_preserves_relative_event_order():
    import json
    from dlp.models import Channel

    items = load_corpus(ROOT / "fixtures")
    rebased = rebase_corpus(items)

    def collect(ch_filter):
        orig: list[tuple[str, str, str]] = []
        new_ts: dict[str, str] = {}
        for ch, raw in items:
            if ch_filter and ch != ch_filter:
                continue
            if ch == Channel.EMAIL:
                for item in raw:
                    env = item.get("envelope") or {}
                    eid = str(env.get("message_id"))
                    orig.append((eid, env.get("ts", ""), eid))
            elif isinstance(raw, str):
                for line in raw.strip().splitlines():
                    ev = json.loads(line)
                    orig.append((ev["id"], ev["ts"], ev["id"]))
        for ch, raw in rebased:
            if ch_filter and ch != ch_filter:
                continue
            if ch == Channel.EMAIL:
                for item in raw:
                    env = item.get("envelope") or {}
                    new_ts[str(env.get("message_id"))] = env.get("ts", "")
            elif isinstance(raw, str):
                for line in raw.strip().splitlines():
                    ev = json.loads(line)
                    new_ts[ev["id"]] = ev["ts"]
        orig.sort(key=lambda x: x[1])
        mapped = [new_ts[x[2]] for x in orig]
        return mapped

    mapped = collect(None)
    assert len(mapped) >= 2
    assert mapped == sorted(mapped)
    assert mapped[0] < mapped[-1]


def test_load_fixtures_rebase_writes_many_incident_days(client, H, app, monkeypatch):
    monkeypatch.setenv("DLP_FIXTURE_REBASE", "1")
    r = client.post("/api/dev/load-fixtures", headers=H("sam"), environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert r.status_code == 200, r.json
    db = app.config["STORE"].db
    if db.dialect == "postgresql":
        days = db.execute("SELECT DISTINCT event_ts::date AS d FROM incidents ORDER BY d")
    else:
        days = db.execute("SELECT DISTINCT substr(event_ts, 1, 10) AS d FROM incidents ORDER BY d")
    assert len(days) >= 20