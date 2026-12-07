"""SIEM forwarder integration tests with local receivers."""
from __future__ import annotations

import json
import socket
import threading
import time

from dlp.siem.forwarder import SiemForwarder


def test_https_webhook_receiver(db, monkeypatch):
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", "")
    got = []
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n)
            got.append(json.loads(raw.decode()))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_a):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/ingest"
    from dlp.siem import config_store

    fwd = SiemForwarder(db)
    config_store.create_destination(
        db, "wh", {"transport": "https_webhook", "format": "json_ecs", "url": url,
                   "filters": {"kinds": ["audit"], "min_severity": "low"}},
    )
    fwd.reload()
    try:
        fwd.emit_audit({"ts": "2026-01-01T00:00:00Z", "actor": "a", "action": "integration.test", "hash": "x"})
        fwd.flush(5)
        assert got and got[0]["events"]
    finally:
        fwd.close()
        srv.shutdown()


def test_syslog_tcp_listener(db, monkeypatch):
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", "")
    packets = []
    ready = threading.Event()

    def serve():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        ready.set()
        port = s.getsockname()[1]
        conn, _ = s.accept()
        data = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        packets.append(data)
        conn.close()
        s.close()
        return port

    port_holder = {}

    def run():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port_holder["port"] = s.getsockname()[1]
        ready.set()
        conn, _ = s.accept()
        packets.append(conn.recv(65535))
        conn.close()
        s.close()

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(2)
    port = port_holder["port"]
    from dlp.siem import config_store

    fwd = SiemForwarder(db)
    config_store.create_destination(
        db, "syslog", {"transport": "syslog_tcp", "format": "cef", "url": f"tcp://127.0.0.1:{port}",
                       "filters": {"kinds": ["audit"], "min_severity": "low"}},
    )
    fwd.reload()
    try:
        fwd.emit_audit({"ts": "2026-01-01T00:00:00Z", "actor": "a", "action": "test", "hash": "h"})
        fwd.flush(6)
        assert packets and b"CEF:" in packets[0]
    finally:
        fwd.close()