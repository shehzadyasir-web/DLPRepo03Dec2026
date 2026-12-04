"""Google Drive client (recorded-style HTTP mock)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dlp.connectors import google_drive


@pytest.fixture
def drive_mock(monkeypatch):
    calls = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            calls.append(("POST", self.path))
            if self.path == "/token":
                return self._json(200, {"access_token": "ya29.mock", "expires_in": 3600})
            self._json(404, {})

        def do_GET(self):
            calls.append(("GET", self.path))
            if self.path.startswith("/drive/v3/changes/startPageToken"):
                return self._json(200, {"startPageToken": "100"})
            if "/changes?" in self.path and "pageToken=100" in self.path:
                if not getattr(H, "gave_changes", False):
                    H.gave_changes = True
                    return self._json(200, {
                        "changes": [{
                            "fileId": "f1",
                            "file": {"id": "f1", "name": "budget.xlsx", "mimeType": "application/vnd.ms-excel",
                                     "modifiedTime": "2026-12-01T12:00:00Z"},
                        }],
                        "newStartPageToken": "101",
                    })
                return self._json(200, {"changes": []})
            if self.path.startswith("/drive/v3/files/f1/permissions"):
                if not getattr(H, "perm_hits", 0):
                    H.perm_hits = 1
                    self.send_response(429)
                    self.send_header("Retry-After", "1")
                    self.end_headers()
                    return
                return self._json(200, {"permissions": [
                    {"type": "user", "role": "reader", "emailAddress": "ally@partner.example"},
                    {"type": "domain", "role": "reader", "domain": "acme.example"},
                ]})
            self._json(404, {})

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    monkeypatch.setenv("DLP_GWS_CLIENT_EMAIL", "svc@proj.iam.gserviceaccount.com")
    monkeypatch.setenv("DLP_GWS_PRIVATE_KEY", "")  # force token injection below
    monkeypatch.setattr(google_drive, "_API", base + "/drive/v3")
    monkeypatch.setattr(google_drive, "_TOKEN_URL", base + "/token")
    client = google_drive.DriveClient(token="ya29.mock")
    yield client, calls
    srv.shutdown()


def test_changes_pagination_and_429_backoff(drive_mock):
    client, calls = drive_mock
    changes, tok = client.list_changes("sharedDrive1")
    assert len(changes) == 1
    assert changes[0]["file"]["name"] == "budget.xlsx"
    assert tok == "101"
    perms = client.permissions("f1")
    assert len(perms) == 2
    risky = client.external_shares("f1", domain="acme.example")
    assert len(risky) == 1
    assert any("partner" in (p.get("emailAddress") or "") for p in risky)
    assert any(c[0] == "GET" and "permissions" in c[1] for c in calls)