"""Google Drive API (service account + domain-wide delegation): changes feed, sharing scan."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterator

from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import ConnectorUnavailable

_DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
_TOKEN_URL = "https://oauth2.googleapis.com/token"
_API = "https://www.googleapis.com/drive/v3"


def live_configured() -> bool:
    return bool(os.environ.get("DLP_GWS_CLIENT_EMAIL") and (
        os.environ.get("DLP_GWS_PRIVATE_KEY") or os.environ.get("DLP_GWS_KEY_FILE")))


def _pem() -> str:
    if os.environ.get("DLP_GWS_PRIVATE_KEY"):
        return os.environ["DLP_GWS_PRIVATE_KEY"].replace("\\n", "\n")
    path = os.environ.get("DLP_GWS_KEY_FILE", "")
    if path and os.path.isfile(path):
        return open(path, encoding="utf-8").read()
    raise ConnectorUnavailable("Google service account key not configured")


def _jwt_assertion() -> str:
    import base64
    from datetime import datetime, timedelta, timezone

    email = os.environ["DLP_GWS_CLIENT_EMAIL"]
    now = datetime.now(timezone.utc)
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = {
        "iss": email,
        "sub": (os.environ.get("DLP_GWS_SUBJECT") or email).strip(),
        "scope": _DRIVE_SCOPE,
        "aud": _TOKEN_URL,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=55)).timestamp()),
    }
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    signing_input = f"{header}.{body}".encode()
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as e:
        raise ConnectorUnavailable("cryptography required for Google Drive JWT") from e
    key = serialization.load_pem_private_key(_pem().encode(), password=None)
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{header}.{body}.{sig_b64}"


def _access_token() -> str:
    assertion = _jwt_assertion()
    data = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion,
    }).encode()
    req = urllib.request.Request(_TOKEN_URL, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())["access_token"]


class DriveClient:
    """Minimal Drive v3 client with 429 backoff."""

    def __init__(self, token: str | None = None):
        self._token = token
        self._cached: str | None = None

    def token(self) -> str:
        if self._token:
            return self._token
        if not self._cached:
            self._cached = _access_token()
        return self._cached

    def request(self, method: str, path: str, query: dict | None = None, body: dict | None = None) -> dict:
        q = urllib.parse.urlencode(query or {})
        url = f"{_API}{path}" + (f"?{q}" if q else "")
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {self.token()}", "Content-Type": "application/json"}
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        for attempt in range(5):
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
                    return json.loads(raw.decode()) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 4:
                    retry = e.headers.get("Retry-After") or e.headers.get("retry-after")
                    time.sleep(int(retry) if retry and str(retry).isdigit() else 2 ** attempt)
                    continue
                if e.code in (503, 500) and attempt < 4:
                    time.sleep(2 ** attempt)
                    continue
                raise ConnectorUnavailable(f"drive HTTP {e.code}") from e
            except OSError as e:
                if attempt < 4:
                    time.sleep(2 ** attempt)
                    continue
                raise ConnectorUnavailable(str(e)) from e
        raise ConnectorUnavailable("drive unreachable")

    def list_changes(self, drive_id: str, *, page_token: str = "", page_size: int = 100) -> tuple[list[dict], str]:
        """Changes.list with pagination; returns (changes, newStartPageToken or nextPageToken)."""
        if page_token.startswith("pt:"):
            query = {"pageToken": page_token[3:], "pageSize": min(page_size, 1000),
                     "includeItemsFromAllDrives": "true", "supportsAllDrives": "true"}
            if drive_id:
                query["driveId"] = drive_id
                query["includeCorpus"] = "user"
            data = self.request("GET", "/changes", query)
            return data.get("changes") or [], data.get("nextPageToken") or data.get("newStartPageToken") or ""
        query = {"pageSize": min(page_size, 100), "fields": "nextPageToken,newStartPageToken"}
        if drive_id:
            query["driveId"] = drive_id
        data = self.request("GET", "/changes/startPageToken", query)
        token = data.get("startPageToken") or ""
        if not token:
            return [], ""
        return self.list_changes(drive_id, page_token=f"pt:{token}", page_size=page_size)

    def iter_changes(self, drive_id: str, start: str = "") -> Iterator[dict]:
        token = start
        while True:
            batch, token = self.list_changes(drive_id, page_token=token)
            for ch in batch:
                yield ch
            if not token or token == start:
                break

    def permissions(self, file_id: str) -> list[dict]:
        data = self.request("GET", f"/files/{urllib.parse.quote(file_id)}/permissions",
                            {"fields": "permissions(type,role,emailAddress,domain,allowFileDiscovery)"})
        return data.get("permissions") or []

    def external_shares(self, file_id: str, *, domain: str = "") -> list[dict]:
        dom = (domain or os.environ.get("DLP_GWS_DOMAIN", "")).lower()
        risky = []
        for p in self.permissions(file_id):
            if p.get("type") == "anyone":
                risky.append(p)
            elif p.get("type") == "domain" and dom and (p.get("domain") or "").lower() != dom:
                risky.append(p)
            elif p.get("type") == "user" and p.get("emailAddress") and dom:
                if not str(p["emailAddress"]).lower().endswith("@" + dom):
                    risky.append(p)
        return risky


def change_to_event(change: dict, user: str, directory: dict[str, dict] | None) -> DlpEvent | None:
    f = change.get("file") or {}
    if not f:
        return None
    name = f.get("name") or "untitled"
    mime = f.get("mimeType") or ""
    fid = f.get("id") or change.get("fileId") or ""
    part = ContentPart("file", f"[drive] {name}", 0, None, [])
    meta = {"drive_file_id": fid, "mime": mime, "removed": change.get("removed", False)}
    return DlpEvent(Channel.CLOUD, "google-drive", "file_changed", f.get("modifiedTime") or "", user,
                    groups_for(directory or {}, user), "google-drive", f"drive://{fid}", [name], None, [part],
                    Visibility.METADATA_ONLY, 0, fid, meta)


def ingest_live(directory: dict[str, dict] | None = None, **cfg: Any) -> list[DlpEvent]:
    if not live_configured():
        raise ConnectorUnavailable("Google Drive credentials not set")
    client = DriveClient(cfg.get("access_token"))
    drives = (cfg.get("drive_ids") or os.environ.get("DLP_GWS_DRIVE_IDS", "")).split(",")
    actor = (os.environ.get("DLP_GWS_SUBJECT") or os.environ["DLP_GWS_CLIENT_EMAIL"]).strip()
    out: list[DlpEvent] = []
    for did in drives:
        did = did.strip()
        if not did:
            continue
        for ch in client.iter_changes(did):
            ev = change_to_event(ch, actor, directory)
            if ev:
                out.append(ev)
            fid = (ch.get("file") or {}).get("id") or ch.get("fileId")
            if fid and ev:
                ext = client.external_shares(fid)
                if ext:
                    ev.metadata["external_permissions"] = len(ext)
    return out