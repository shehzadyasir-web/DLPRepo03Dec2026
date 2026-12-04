"""Phase 2 IM connectors (Slack / Teams) simulated via fixtures."""
from __future__ import annotations

from pathlib import Path

from dlp.connectors import im_slack, im_teams
from dlp.models import Channel
from dlp.rbac import Principal

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"


def test_slack_fixture_ingest_creates_incidents(svc, P):
    events = im_slack.ingest_raw("__fixtures__", FIX, svc.identity.as_policy_directory())
    assert len(events) >= 1
    assert events[0].event_type == "im_message"
    import json
    raw = json.dumps({
        "source": "slack",
        "id": "sl-x",
        "ts": "2026-11-21T09:00:00Z",
        "user": "alice@acme.example",
        "channel": "ext",
        "workspace": "acme.slack.com",
        "text": "4111111111111111",
        "external": True,
    })
    r = svc.ingest(Channel.CLOUD, raw, P("svc"))
    assert r["incidents"]


def test_teams_fixture_simulated(svc):
    evs = im_teams.ingest_raw("__fixtures__", FIX)
    assert any(e.attributes.get("im_provider") == "teams" for e in evs)


def test_cloud_connector_fixture_hooks(client, H):
    r = client.post("/api/ingest/cloud", headers=H("svc"), data="__slack_fixtures__")
    assert r.status_code == 200
    assert r.json["events"] >= 1