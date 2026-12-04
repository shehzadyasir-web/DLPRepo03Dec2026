"""ITSM ticket creation (generic webhook, Jira, ServiceNow)."""
from __future__ import annotations

import base64
import json
import logging
import os
import time
import urllib.request
from typing import Any, Callable

log = logging.getLogger("dlp.response")

POST = Callable[[str, dict], Any]


def post_json(url: str, body: dict, headers: dict | None = None, timeout: int = 20) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        raw = r.read().decode()
        return json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}


class TicketService:
    def __init__(self, env: dict | None = None, post: POST | None = None):
        e = env or dict(os.environ)
        self.post = post or post_json
        self.mode = (e.get("DLP_TICKET_ADAPTER") or "generic").lower()
        self.url = e.get("DLP_TICKET_WEBHOOK_URL") or e.get("DLP_WEBHOOK_URL")
        self.jira_url = e.get("DLP_JIRA_REST_URL")
        self.jira_user = e.get("DLP_JIRA_USER")
        self.jira_token = e.get("DLP_JIRA_API_TOKEN")
        self.sn_url = e.get("DLP_SERVICENOW_REST_URL")
        self.sn_user = e.get("DLP_SERVICENOW_USER")
        self.sn_pass = e.get("DLP_SERVICENOW_PASSWORD")

    @property
    def enabled(self) -> bool:
        if self.mode == "jira":
            return bool(self.jira_url and self.jira_user and self.jira_token)
        if self.mode == "servicenow":
            return bool(self.sn_url and self.sn_user and self.sn_pass)
        return bool(self.url)

    def create(self, incident: dict, actor: str) -> dict:
        f = self._fields(incident)
        attempts = 3
        last_err = None
        for i in range(attempts):
            try:
                if self.mode == "jira":
                    return self._jira(f)
                if self.mode == "servicenow":
                    return self._servicenow(f)
                if not self.url:
                    raise ValueError("DLP_TICKET_WEBHOOK_URL not configured")
                return self.post(self.url, {"type": "dlp_ticket", "actor": actor, **f})
            except Exception as e:  # noqa: BLE001
                last_err = e
                time.sleep(0.5 * (2 ** i))
        raise last_err  # type: ignore[misc]

    def _fields(self, inc: dict) -> dict:
        s = inc.get("summary") or {}
        return {
            "incident_id": inc.get("id"),
            "severity": inc.get("severity"),
            "channel": inc.get("channel"),
            "event_type": inc.get("event_type"),
            "user": inc.get("user"),
            "host": s.get("host"),
            "destination": inc.get("destination"),
            "rules": inc.get("rules"),
            "effective_action": inc.get("effective_action"),
        }

    def _jira(self, f: dict) -> dict:
        auth = base64.b64encode(f"{self.jira_user}:{self.jira_token}".encode()).decode()
        body = {
            "fields": {
                "project": {"key": os.environ.get("DLP_JIRA_PROJECT", "DLP")},
                "summary": f"DLP {f['incident_id']} {f['severity']}",
                "description": json.dumps(f, indent=2),
                "issuetype": {"name": os.environ.get("DLP_JIRA_ISSUE_TYPE", "Task")},
            }
        }
        return self.post(self.jira_url.rstrip("/") + "/rest/api/2/issue", body,
                         headers={"Authorization": f"Basic {auth}"})

    def _servicenow(self, f: dict) -> dict:
        auth = base64.b64encode(f"{self.sn_user}:{self.sn_pass}".encode()).decode()
        body = {
            "short_description": f"DLP {f['incident_id']}",
            "description": json.dumps(f, indent=2),
            "urgency": "1" if f.get("severity") in ("critical", "high") else "2",
        }
        table = os.environ.get("DLP_SERVICENOW_TABLE", "incident")
        return self.post(self.sn_url.rstrip("/") + f"/api/now/table/{table}", body,
                         headers={"Authorization": f"Basic {auth}"})