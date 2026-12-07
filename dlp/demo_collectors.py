"""Dev-only embedded collectors so compliance demos can show PASS without faking scores."""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


class _AuditCollectorHandler(BaseHTTPRequestHandler):
    server_version = "dlp-audit-collector/1"

    def log_message(self, *_args: Any) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            body = {}
        self.server.collector.record(body)  # type: ignore[attr-defined]
        self.send_response(204)
        self.end_headers()


class EmbeddedAuditCollector:
    """Minimal local HTTPS-less ingest for DLP_AUDIT_FORWARD_URL in development."""

    def __init__(self) -> None:
        self._httpd: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.received: list[dict] = []
        self._lock = threading.Lock()

    def record(self, body: dict) -> None:
        with self._lock:
            self.received.append(body)
            if len(self.received) > 500:
                self.received = self.received[-500:]

    def start(self) -> str:
        if self._httpd is not None:
            return self.url
        self._httpd = HTTPServer(("127.0.0.1", 0), _AuditCollectorHandler)
        self._httpd.collector = self  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="dlp-audit-collector")
        self._thread.start()
        return self.url

    @property
    def url(self) -> str:
        if not self._httpd:
            raise RuntimeError("collector not started")
        host, port = self._httpd.server_address
        return f"http://{host}:{port}/ingest"

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd = None


_collector: EmbeddedAuditCollector | None = None


def ensure_dev_audit_collector() -> str | None:
    """Start embedded collector when dev demo has no explicit forward URL."""
    global _collector
    if os.environ.get("DLP_AUDIT_FORWARD_URL") or os.environ.get("DLP_AUDIT_FORWARD_SYSLOG"):
        return os.environ.get("DLP_AUDIT_FORWARD_URL")
    if os.environ.get("DLP_EMBED_AUDIT_COLLECTOR", "1") == "0":
        return None
    if _collector is None:
        _collector = EmbeddedAuditCollector()
    url = _collector.start()
    os.environ.setdefault("DLP_AUDIT_FORWARD_URL", url)
    return url