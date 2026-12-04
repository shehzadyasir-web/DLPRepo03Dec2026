"""Microsoft Graph live IM/Teams message ingest (client credentials)."""
from __future__ import annotations

import os
from typing import Any

from ..graph import GraphClient, GraphError
from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility


def live_configured() -> bool:
    need = ("DLP_GRAPH_TENANT_ID", "DLP_GRAPH_CLIENT_ID", "DLP_GRAPH_CLIENT_SECRET")
    return all(os.environ.get(k) for k in need)


def _client() -> GraphClient:
    return GraphClient(
        os.environ["DLP_GRAPH_TENANT_ID"],
        os.environ["DLP_GRAPH_CLIENT_ID"],
        os.environ["DLP_GRAPH_CLIENT_SECRET"],
        graph=os.environ.get("DLP_GRAPH_URL", "https://graph.microsoft.com/v1.0"),
        login=os.environ.get("DLP_GRAPH_LOGIN", "https://login.microsoftonline.com"),
    )


def fetch_teams_messages(team_id: str, channel_id: str, *, top: int = 50) -> list[dict]:
    """GET /teams/{team}/channels/{channel}/messages with @odata.nextLink pagination."""
    c = _client()
    path = f"/teams/{team_id}/channels/{channel_id}/messages?$top={min(top, 50)}"
    out: list[dict] = []
    while path:
        data = c.get(path if path.startswith("http") else path)
        out.extend(data.get("value") or [])
        path = data.get("@odata.nextLink") or ""
        if len(out) >= top:
            break
    return out[:top]


def message_to_event(msg: dict, directory: dict[str, dict] | None, tenant: str) -> DlpEvent:
    user = ((msg.get("from") or {}).get("user") or {}).get("email") or ((msg.get("from") or {}).get("user") or {}).get("id")
    text = (msg.get("body") or {}).get("content") or ""
    if (msg.get("body") or {}).get("contentType") == "html":
        text = text.replace("<br>", "\n")
    dest = f"teams:{tenant}#{msg.get('channelIdentity', {}).get('channelId', 'chat')}"
    part = ContentPart("message", text, len(text), None, [])
    vis = Visibility.CONTENT if text.strip() else Visibility.METADATA_ONLY
    ts = msg.get("createdDateTime") or msg.get("lastModifiedDateTime") or ""
    external = any((m.get("roles") or []) for m in (msg.get("mentions") or []))
    attrs = {"im_provider": "teams", "provider": "teams", "operation": "message", "external": external,
             "graph_id": msg.get("id")}
    return DlpEvent(Channel.CLOUD, "im-teams", "im_message", ts, user, groups_for(directory or {}, user), tenant,
                    dest, [dest], None, [part], vis, len(text.encode()), msg.get("id"), attrs)


def ingest_live(directory: dict[str, dict] | None = None, **cfg: Any) -> list[DlpEvent]:
    if not live_configured():
        raise GraphError("DLP_GRAPH_* not set")
    teams = (cfg.get("teams") or os.environ.get("DLP_GRAPH_TEAMS", "")).split(",")
    out: list[DlpEvent] = []
    tenant = os.environ.get("DLP_GRAPH_TENANT_DOMAIN", "tenant")
    for spec in teams:
        spec = spec.strip()
        if not spec or "/" not in spec:
            continue
        team_id, ch_id = spec.split("/", 1)
        for msg in fetch_teams_messages(team_id, ch_id):
            out.append(message_to_event(msg, directory, tenant))
    return out