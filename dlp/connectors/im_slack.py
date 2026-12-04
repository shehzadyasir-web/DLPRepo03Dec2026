"""Slack Enterprise IM ingest (simulated from fixtures when DLP_SLACK_* creds are absent)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import ConnectorUnavailable


def live_configured() -> bool:
    return bool(os.environ.get("DLP_SLACK_BOT_TOKEN"))


def event_from_record(r: dict, directory: dict[str, dict] | None = None) -> DlpEvent:
    user = r.get("user")
    workspace = r.get("workspace", "unknown")
    dest = f"slack:{workspace}#{r.get('channel', 'dm')}"
    if r.get("external"):
        dests = [dest, "external:slack-connect"]
    else:
        dests = [dest]
    text = r.get("text") or ""
    part = ContentPart(r.get("channel") or "message", text, len(text), None, [])
    vis = Visibility.CONTENT if text else Visibility.METADATA_ONLY
    attrs = {
        "im_provider": "slack",
        "im_channel": r.get("channel"),
        "workspace": workspace,
        "external": bool(r.get("external")),
        "provider": "slack",
        "operation": "message",
    }
    return DlpEvent(
        Channel.CLOUD,
        "im-slack",
        "im_message",
        r["ts"],
        user,
        r.get("groups") or groups_for(directory or {}, user),
        workspace,
        dest,
        dests,
        None,
        [part],
        vis,
        len(text.encode()),
        r.get("id"),
        attrs,
    )


def load_fixture_lines(fixtures_dir: Path) -> list[dict]:
    p = fixtures_dir / "im_slack.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def ingest_raw(raw: Any, fixtures_dir: Path, directory: dict[str, dict] | None = None) -> list[DlpEvent]:
    if live_configured() and (raw in (None, "", b"") or (isinstance(raw, str) and raw.strip() == "__live__")):
        from .slack_api import ingest_live
        return ingest_live(directory)
    if live_configured():
        raise ConnectorUnavailable("Slack live ingest needs raw '__live__' or unset DLP_SLACK_BOT_TOKEN for fixtures")
    if raw in (None, "", b""):
        recs = load_fixture_lines(fixtures_dir)
    elif isinstance(raw, str) and raw.strip() == "__fixtures__":
        recs = load_fixture_lines(fixtures_dir)
    elif isinstance(raw, str):
        recs = [json.loads(l) for l in raw.splitlines() if l.strip()]
    elif isinstance(raw, dict):
        recs = [raw]
    else:
        recs = list(raw)
    return [event_from_record(r, directory) for r in recs]