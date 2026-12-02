"""dlp/graph.py: Microsoft Graph collector against a local mock of the Graph endpoints (synthetic tenant)."""
from __future__ import annotations

import io
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dlp.connectors.cloud import CloudConnector
from dlp.graph import GraphClient, collect, mail_items
from dlp.models import Visibility
from dlp.rbac import Principal

MIME = (b"From: alice@acme.example\r\nTo: partner@outside.example\r\nSubject: card list\r\n"
        b"Message-ID: <m1@acme.example>\r\nContent-Type: text/plain\r\n\r\n"
        b"4111 1111 1111 1111\r\n5555 5555 5555 4444\r\n")


def docx(text: str) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f'<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p>'
                                        "</w:body></w:document>")
    return b.getvalue()


@pytest.fixture
def graph():
    st = {"round": 0, "throttled": False, "tokens": 0}
    files = {"f1": b"meeting notes, nothing sensitive", "f2": docx("Customer card 4111 1111 1111 1111 exp 12/28"),
             "f3": b"SSN 219-09-9999 and 078-05-1120"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj=None, raw=None, headers=None):
            b = raw if raw is not None else json.dumps(obj).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            st["tokens"] += 1
            self._send(200, {"access_token": "synthetic-graph-token", "expires_in": 3600})

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer synthetic-graph-token"
            base = f"http://127.0.0.1:{self.server.server_address[1]}"
            p = self.path
            if p.startswith("/drives/d1/root/delta"):
                if "token=1" in p:                       # second run: changes since the baseline
                    if not st["throttled"]:
                        st["throttled"] = True
                        return self._send(429, {}, headers={"Retry-After": "0"})
                    return self._send(200, {"value": [
                        {"id": "f1", "name": "notes.txt", "size": len(files["f1"]), "file": {},
                         "lastModifiedDateTime": "2026-11-30T09:00:00Z",
                         "lastModifiedBy": {"user": {"email": "bob@acme.example"}}, "eTag": "e1",
                         "webUrl": "https://acme-my.sharepoint.com/personal/bob/Documents/notes.txt"},
                        {"id": "dir", "name": "folder", "folder": {}}],
                        "@odata.nextLink": f"{base}/drives/d1/root/delta?token=1&page=2"} if "page=2" not in p else {
                        "value": [{"id": "f2", "name": "cards.docx", "size": len(files["f2"]), "file": {},
                                   "lastModifiedDateTime": "2026-11-30T09:05:00Z", "eTag": "e2",
                                   "lastModifiedBy": {"user": {"email": "alice@acme.example"}},
                                   "shared": {"scope": "anonymous"},
                                   "webUrl": "https://acme-my.sharepoint.com/personal/alice/Documents/cards.docx"},
                                  {"id": "gone", "deleted": {}, "file": {}}],
                        "@odata.deltaLink": f"{base}/drives/d1/root/delta?token=2"})
                return self._send(200, {"value": [{"id": "old", "name": "x", "file": {}}],
                                        "@odata.deltaLink": f"{base}/drives/d1/root/delta?token=1"})
            if p.startswith("/drives/d1/items/"):
                return self._send(200, raw=files[p.split("/")[4]])
            if "/mailFolders/sentitems/messages/delta" in p:
                if "token=1" in p:
                    return self._send(200, {"value": [{"id": "AAMk-m1", "sentDateTime": "2026-11-30T09:10:00Z",
                                                       "from": {"emailAddress": {"address": "alice@acme.example"}},
                                                       "toRecipients": [{"emailAddress": {"address": "partner@outside.example"}}],
                                                       "bccRecipients": [{"emailAddress": {"address": "me@home.example"}}]},
                                                      {"id": "AAMk-x", "@removed": {"reason": "deleted"}}],
                                            "@odata.deltaLink": f"{base}/users/alice/mailFolders/sentitems/messages/delta?token=2"})
                return self._send(200, {"value": [], "@odata.deltaLink":
                                        f"{base}/users/alice/mailFolders/sentitems/messages/delta?token=1"})
            if p.endswith("/messages/AAMk-m1/$value"):
                return self._send(200, raw=MIME)
            self._send(404, {})

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield GraphClient("tenant-1", "app-1", "synthetic", graph=base, login=base, sleep=lambda s: None), st
    srv.shutdown()


def test_first_pass_baselines_then_reports_changes(svc, store, graph, tmp_path):
    client, st = graph
    p = Principal("graph-collector", ["ingest_service"], [])
    state = tmp_path / "graph_state.json"
    first = collect(svc, p, client, ["d1"], ["alice@acme.example"], state, "acme")
    assert first["cloud_events"] == 0 and first["mail_events"] == 0 and len(first["baselined"]) == 2
    second = collect(svc, p, client, ["d1"], ["alice@acme.example"], state, "acme")
    assert second["cloud_events"] == 3                 # notes upload, cards upload, cards anyone-link share
    assert second["mail_events"] == 1 and second["incidents"] >= 3
    assert st["throttled"] and st["tokens"] == 1        # 429 retried; token cached across calls
    incs = store.list_incidents(None, None, None, None, None, None, None, 50)["items"]
    chans = {i["channel"] for i in incs}
    assert chans == {"cloud", "email"}
    assert any(i["user"] == "alice@acme.example" and i["channel"] == "email" for i in incs)
    assert all(i["user"] != "bob@acme.example" for i in incs)      # the clean file raised nothing
    assert "token=2" in json.loads(state.read_text())["drive:d1"]


def test_download_past_the_limit_is_not_the_whole_file():
    body = b"PREFIX-" + b"4111111111111111"

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            raw = b'{"access_token":"t","expires_in":3600}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        client = GraphClient("tenant", "app", "synthetic", graph=base, login=base, sleep=lambda s: None)
        data, truncated = client.get_bytes("/file", limit=len(b"PREFIX-"))
    finally:
        srv.shutdown()
    assert truncated and data == b"PREFIX-" and b"4111" not in data


def test_truncated_mail_and_cloud_file_are_not_fully_inspected():
    class Stub:
        def get_bytes(self, path, limit=None):
            raw = b"Subject: hi\r\n\r\n" + b"A" * 40 + b"4111 1111 1111 1111"
            if limit is not None and len(raw) > limit:
                return raw[:limit], True
            return raw, False

    got = mail_items(Stub(), "alice@acme.example",
                     [{"id": "m-long", "sentDateTime": "2026-11-30T09:10:00Z",
                       "from": {"emailAddress": {"address": "alice@acme.example"}},
                       "toRecipients": [{"emailAddress": {"address": "x@outside.example"}}]}],
                     max_file=4)
    assert got[0]["envelope"]["truncated"] is True and b"4111" not in got[0]["message"]
    ev = CloudConnector()._one({"id": "G1", "ts": "2026-11-30T09:00:00Z", "source": "m365", "operation": "upload",
                                "user": "alice@acme.example", "tenant": "evil.example",
                                "file": {"name": "a.txt", "size": 99999, "truncated": True,
                                         "content": "4111 1111 1111 1111"}})
    assert ev.visibility == Visibility.UNINSPECTABLE
    assert any(p.text and "4111" in p.text for p in ev.parts)
    assert any(not p.inspectable for p in ev.parts)
