"""Microsoft Graph collector: OneDrive / SharePoint file activity (cloud channel) and sent mail (email channel).

    python -m dlp.cli graph-collect            # one pass; schedule it every few minutes (k8s CronJob)

Environment
  DLP_GRAPH_TENANT_ID, DLP_GRAPH_CLIENT_ID, DLP_GRAPH_CLIENT_SECRET   app registration (client credentials)
  DLP_GRAPH_DRIVES     comma-separated drive ids to watch (OneDrive for Business or document libraries)
  DLP_GRAPH_MAILBOXES  comma-separated mailbox UPNs whose Sent Items are inspected
  DLP_GRAPH_MAX_FILE   largest file downloaded for inspection (default 10 MB; bigger ones: metadata only)
  DLP_GRAPH_STATE      where the delta links are kept (default <data>/graph_state.json)

Application permissions (admin consent): Files.Read.All (or Sites.Selected for named sites) and Mail.Read
(limit it with an Exchange application access policy to the mailboxes listed). Read-only: this collector never
changes anything in the tenant. Remediation (removing a sharing link, moving to quarantine) stays simulated.

How it works
  * Drives: /drives/{id}/root/delta. The first run only records the delta link (no back-fill of the whole
    drive); later runs report new and changed files as cloud "upload" events with their content (files up to
    the size limit), and files shared with an anonymous ("anyone") link as "share" events.
  * Mail: /users/{upn}/mailFolders/sentitems/messages/delta, then each new message's MIME ($value) goes to
    the email channel with the envelope taken from the message (to, cc and bcc recipients).
  * Throttling: HTTP 429/503 are retried after Retry-After (up to 3 times).

STATUS: implemented and tested against a local mock of the Graph endpoints (tests/test_graph.py). NOT yet tested
against a real Microsoft 365 tenant (needs the owner's approval and a test tenant).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .models import Channel

TIMEOUT = 30


class GraphError(RuntimeError):
    pass


class GraphClient:
    def __init__(self, tenant: str, client_id: str, secret: str, graph: str = "https://graph.microsoft.com/v1.0",
                 login: str = "https://login.microsoftonline.com", sleep=time.sleep):
        self.tenant, self.client_id, self.secret = tenant, client_id, secret
        self.graph, self.login, self.sleep = graph.rstrip("/"), login.rstrip("/"), sleep
        self._tok, self._exp = None, 0.0

    def token(self) -> str:
        if self._tok and time.time() < self._exp - 60:
            return self._tok
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                       "client_secret": self.secret,
                                       "scope": "https://graph.microsoft.com/.default"}).encode()
        d = json.loads(self._raw("POST", f"{self.login}/{self.tenant}/oauth2/v2.0/token", body,
                                 {"Content-Type": "application/x-www-form-urlencoded"}, auth=False))
        self._tok, self._exp = d["access_token"], time.time() + int(d.get("expires_in", 3600))
        return self._tok

    def _raw(self, method: str, url: str, body: bytes | None = None, headers: dict | None = None,
             auth: bool = True, limit: int | None = None) -> bytes:
        h = dict(headers or {})
        if auth:
            h["Authorization"] = f"Bearer {self.token()}"
        for attempt in range(4):
            req = urllib.request.Request(url, data=body, method=method, headers=h)
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    return r.read(limit + 1 if limit else -1)
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < 3:
                    self.sleep(min(60, int(e.headers.get("Retry-After") or 2 ** attempt)))
                    continue
                raise GraphError(f"{method} {urllib.parse.urlsplit(url).path}: HTTP {e.code}") from None
        raise GraphError("unreachable")

    def get(self, path_or_url: str) -> dict:
        url = path_or_url if path_or_url.startswith("http") else self.graph + path_or_url
        return json.loads(self._raw("GET", url))

    def get_bytes(self, path: str, limit: int | None = None) -> tuple[bytes, bool]:
        """Download bytes. The second value is true when the body was longer than `limit`.

        `_raw` reads one extra byte as a sentinel. Callers used to keep that byte and treat the prefix as
        the whole file, so a message past the cap was parsed as if it had been fully inspected.
        """
        data = self._raw("GET", self.graph + path, limit=limit)
        if limit is not None and len(data) > limit:
            return data[:limit], True
        return data, False

    def delta(self, start: str) -> tuple[list[dict], str]:
        """Follow @odata.nextLink pages; returns (items, deltaLink)."""
        items, url = [], start
        while True:
            d = self.get(url)
            items += d.get("value", [])
            if "@odata.nextLink" in d:
                url = d["@odata.nextLink"]
            elif "@odata.deltaLink" in d:
                return items, d["@odata.deltaLink"]
            else:
                raise GraphError("delta response without next or delta link")


def _who(item: dict) -> str | None:
    u = ((item.get("lastModifiedBy") or {}).get("user") or {})
    return u.get("email") or u.get("userPrincipalName") or u.get("displayName")


def drive_records(client: GraphClient, drive: str, items: list[dict], tenant: str, max_file: int) -> list[dict]:
    out = []
    for it in items:
        if "file" not in it or "deleted" in it:
            continue
        size = int(it.get("size") or 0)
        f = {"name": it.get("name"), "size": size, "labels": [], "sha256": None}
        if size <= max_file:
            from .connectors.email import extract_parts         # same extractor as mail attachments (OOXML, zip, PDF)
            data, truncated = client.get_bytes(f"/drives/{drive}/items/{it['id']}/content", limit=max_file)
            if truncated:
                # The size Graph advertised was a lie, or the body ran past the cap. A prefix hash is not
                # the file's hash, and the event must say the file was not fully inspected.
                f["truncated"] = True
            else:
                f["sha256"] = hashlib.sha256(data).hexdigest()
            parts = extract_parts(it.get("name") or "file", data, [])
            text = "\n".join(p.text for p in parts if p.text)
            if text:
                f["content"] = text
        # the SharePoint host (acme-my.sharepoint.com) is what org.sanctioned_cloud lists; tenant is the fallback
        host = urllib.parse.urlsplit(it.get("webUrl") or "").hostname or tenant
        base = {"ts": it.get("lastModifiedDateTime"), "source": "m365", "user": _who(it), "tenant": host}
        out.append({**base, "id": f"GRAPH-{it['id']}-{it.get('eTag', '')[-12:]}", "operation": "upload", "file": f})
        if ((it.get("shared") or {}).get("scope")) == "anonymous":
            out.append({**base, "id": f"GRAPH-SHARE-{it['id']}", "operation": "share", "file": f,
                        "share": {"scope": "anyone", "recipients": []}})
    return out


def mail_items(client: GraphClient, upn: str, msgs: list[dict], max_file: int) -> list[dict]:
    out = []
    for m in msgs:
        if "@removed" in m:
            continue
        mime, truncated = client.get_bytes(f"/users/{urllib.parse.quote(upn)}/messages/{m['id']}/$value",
                                           limit=max_file * 3)
        rcpt = [r["emailAddress"]["address"] for k in ("toRecipients", "ccRecipients", "bccRecipients")
                for r in (m.get(k) or []) if (r.get("emailAddress") or {}).get("address")]
        sender = ((m.get("from") or {}).get("emailAddress") or {}).get("address") or upn
        out.append({"envelope": {"sender": sender, "recipients": rcpt, "message_id": f"GRAPH-MAIL-{m['id'][-24:]}",
                                 "ts": m.get("sentDateTime"), "truncated": truncated},
                    "message": mime})
    return out


def collect(svc, principal, client: GraphClient, drives: list[str], mailboxes: list[str], state_path: Path,
            tenant: str, max_file: int = 10 * 1024 * 1024) -> dict:
    """One collection pass. The first pass per drive/mailbox only stores the delta link."""
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    summary = {"cloud_events": 0, "mail_events": 0, "incidents": 0, "baselined": []}
    for d in drives:
        key = f"drive:{d}"
        items, link = client.delta(state.get(key) or f"/drives/{d}/root/delta")
        if key in state:
            recs = drive_records(client, d, items, tenant, max_file)
            if recs:
                r = svc.ingest(Channel.CLOUD, "\n".join(json.dumps(x) for x in recs), principal)
                summary["cloud_events"] += len(recs)
                summary["incidents"] += len(r.get("incidents", []))
        else:
            summary["baselined"].append(key)
        state[key] = link
    for u in mailboxes:
        key = f"mail:{u}"
        sel = "?$select=id,from,toRecipients,ccRecipients,bccRecipients,sentDateTime"
        msgs, link = client.delta(state.get(key) or f"/users/{urllib.parse.quote(u)}/mailFolders/sentitems/messages/delta{sel}")
        if key in state:
            items = mail_items(client, u, msgs, max_file)
            if items:
                r = svc.ingest(Channel.EMAIL, items, principal)
                summary["mail_events"] += len(items)
                summary["incidents"] += len(r.get("incidents", []))
        else:
            summary["baselined"].append(key)
        state[key] = link
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, state_path)
    return summary
