"""Microsoft Teams IM ingest (simulated from fixtures when DLP_GRAPH_* creds are absent)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import ConnectorUnavailable


def live_configured() -> bool:
    need = ("DLP_GRAPH_TENANT_ID", "DLP_GRAPH_CLIENT_ID", "DLP_GRAPH_CLIENT_SECRET")
    return all(os.environ.get(k) for k in need)


def event_from_record(r: dict, directory: dict[str, dict] | None = None) -> DlpEvent:
    user = r.get("user")
    tenant = r.get("tenant", "unknown")
    dest = f"teams:{tenant}#{r.get('channel', 'chat')}"
    dests = [dest, "external:teams-guest"] if r.get("external") else [dest]
    text = r.get("text") or ""
    part = ContentPart(r.get("channel") or "message", text, len(text), None, [])
    vis = Visibility.CONTENT if text else Visibility.METADATA_ONLY
    attrs = {
        "im_provider": "teams",
        "im_channel": r.get("channel"),
        "tenant": tenant,
        "external": bool(r.get("external")),
        "provider": "teams",
        "operation": "message",
    }
    return DlpEvent(
        Channel.CLOUD,
        "im-teams",
        "im_message",
        r["ts"],
        user,
        r.get("groups") or groups_for(directory or {}, user),
        tenant,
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
    p = fixtures_dir / "im_teams.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def ingest_raw(raw: Any, fixtures_dir: Path, directory: dict[str, dict] | None = None) -> list[DlpEvent]:
    if live_configured() and (raw in (None, "", b"") or (isinstance(raw, str) and raw.strip() == "__live__")):
        from .graph_im import ingest_live
        return ingest_live(directory)
    if live_configured():
        raise ConnectorUnavailable("Teams live ingest needs raw '__live__' or unset DLP_GRAPH_* for fixtures")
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