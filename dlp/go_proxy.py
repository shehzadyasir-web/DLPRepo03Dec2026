"""Proxy selected management API requests to the Go dlpd service (incremental migration)."""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.request

log = logging.getLogger("dlp.go_proxy")

# (method, path regex) -> Go path template. Unlisted routes stay on Flask.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("GET", re.compile(r"^/api/me$")),
    ("GET", re.compile(r"^/api/incidents$")),
    ("GET", re.compile(r"^/api/incidents/(INC-\d{8})$")),
    ("GET", re.compile(r"^/api/overview$")),
    ("GET", re.compile(r"^/api/stats$")),
    ("GET", re.compile(r"^/api/agents$")),
    ("GET", re.compile(r"^/api/audit$")),
    ("GET", re.compile(r"^/api/policy/versions$")),
    ("GET", re.compile(r"^/api/policy/versions/\d+$")),
    ("GET", re.compile(r"^/api/agent-releases$")),
    ("GET", re.compile(r"^/api/agent-enrollment-tokens$")),
    ("POST", re.compile(r"^/api/incidents/(INC-\d{8})/assign$")),
    ("POST", re.compile(r"^/api/incidents/(INC-\d{8})/status$")),
    ("POST", re.compile(r"^/api/incidents/(INC-\d{8})/comments$")),
]


def go_api_url() -> str | None:
    return os.environ.get("DLP_GO_API_URL") or None


def should_proxy(method: str, path: str) -> bool:
    for m, pat in _RULES:
        if m == method and pat.match(path):
            return True
    return False


def forward(go_base: str, method: str, path: str, query: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
    url = go_base.rstrip("/") + path + (("?" + query) if query else "")
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in headers.items():
        if k.lower() in ("host", "content-length"):
            continue
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def try_proxy(request) -> tuple | None:
    """Return (body, status, headers_dict) or None to continue with Flask."""
    base = go_api_url()
    if not base or not should_proxy(request.method, request.path):
        return None
    status, hdrs, body = forward(
        base, request.method, request.path, request.query_string.decode(),
        {k: v for k, v in request.headers.items()},
        request.get_data() if request.method not in ("GET", "HEAD") else None,
    )
    ctype = hdrs.get("Content-Type", "application/json")
    if "application/json" in ctype:
        try:
            return json.loads(body.decode()), status, {"Content-Type": "application/json"}
        except json.JSONDecodeError:
            pass
    return body, status, {"Content-Type": ctype}