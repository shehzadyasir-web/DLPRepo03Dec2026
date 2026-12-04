"""Slack Events / Web API ingest with signing-secret verification."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import ConnectorUnavailable


def live_configured() -> bool:
    return bool(os.environ.get("DLP_SLACK_BOT_TOKEN"))


def verify_signature(secret: str, body: bytes, timestamp: str, sig: str) -> bool:
    if not secret or abs(time.time() - int(timestamp or 0)) > 60 * 5:
        return False
    base = f"v0:{timestamp}:{body.decode('utf-8', 'ignore')}".encode()
    expect = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, sig or "")


def _api(method: str, **params) -> dict:
    tok = os.environ["DLP_SLACK_BOT_TOKEN"]
    data = urllib.parse.urlencode({"token": tok, **params}).encode()
    req = urllib.request.Request("https://slack.com/api/" + method, data=data)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.loads(r.read().decode())
            if out.get("ok"):
                return out
            if out.get("error") in ("ratelimited", "service_unavailable") and attempt < 3:
                time.sleep(int(out.get("retry_after") or 2 ** attempt))
                continue
            raise ConnectorUnavailable(out.get("error", "slack_api_error"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise
    raise ConnectorUnavailable("slack unreachable")


def fetch_channel_history(channel: str, *, cursor: str = "", limit: int = 100) -> tuple[list[dict], str]:
    out = _api("conversations.history", channel=channel, limit=min(limit, 200), cursor=cursor)
    return out.get("messages") or [], out.get("response_metadata", {}).get("next_cursor", "")


def message_to_event(msg: dict, workspace: str, directory: dict[str, dict] | None) -> DlpEvent:
    user = msg.get("user") or msg.get("username") or "unknown"
    text = msg.get("text") or ""
    dest = f"slack:{workspace}#{msg.get('channel', 'dm')}"
    part = ContentPart("message", text, len(text), None, [])
    ts = msg.get("ts", "")
    if ts and not ts.endswith("Z"):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(float(ts.split(".")[0])))
    return DlpEvent(Channel.CLOUD, "im-slack", "im_message", ts, user, groups_for(directory or {}, user),
                    workspace, dest, [dest], None, [part], Visibility.CONTENT if text else Visibility.METADATA_ONLY,
                    len(text.encode()), msg.get("client_msg_id") or msg.get("ts"), {"im_provider": "slack"})


def ingest_live(directory: dict[str, dict] | None = None, **cfg: Any) -> list[DlpEvent]:
    if not live_configured():
        raise ConnectorUnavailable("unset DLP_SLACK_BOT_TOKEN")
    workspace = cfg.get("workspace") or os.environ.get("DLP_SLACK_WORKSPACE", "workspace")
    channels = (cfg.get("channels") or os.environ.get("DLP_SLACK_CHANNELS", "")).split(",")
    out: list[DlpEvent] = []
    for ch in channels:
        ch = ch.strip()
        if not ch:
            continue
        cursor = ""
        for _ in range(20):
            msgs, cursor = fetch_channel_history(ch, cursor=cursor)
            for m in msgs:
                if m.get("subtype"):
                    continue
                out.append(message_to_event(m, workspace, directory))
            if not cursor:
                break
    return out