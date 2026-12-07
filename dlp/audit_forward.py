"""Forward hash-chained audit records to a central collector (PCI DSS 10.3.3)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
import urllib.request
from typing import Any, Callable
from urllib.parse import urlparse

log = logging.getLogger("dlp.audit_forward")

POST = Callable[[str, dict], None]


def _default_post(url: str, body: dict, *, timeout: float = 8.0) -> None:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        if r.status >= 300:
            raise OSError(f"audit forward HTTP {r.status}")


def _syslog_rfc5424(line: str, host: str, port: int, use_tls: bool, ca: str | None) -> None:
    pri = 134  # local use 1, info
    msg = f"<{pri}>1 {dt.datetime.now(dt.timezone.utc).isoformat()}Z dlp-audit - - - - {line}\n".encode()
    sock: socket.socket
    if use_tls:
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        sock = ctx.wrap_socket(socket.socket(socket.AF_INET, socket.SOCK_STREAM), server_hostname=host)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(8.0)
        sock.connect((host, port))
        sock.sendall(msg)
    finally:
        sock.close()


class AuditForwarder:
    def __init__(
        self,
        env: dict | None = None,
        post: POST | None = None,
    ):
        e = env or {}
        self.http_url = e.get("DLP_AUDIT_FORWARD_URL") or None
        self.syslog_target = e.get("DLP_AUDIT_FORWARD_SYSLOG") or None
        self.syslog_tls = e.get("DLP_AUDIT_FORWARD_SYSLOG_TLS", "0") == "1"
        self.syslog_ca = e.get("DLP_AUDIT_FORWARD_SYSLOG_TLS_CA") or None
        self._post = post or _default_post
        self.stats = {
            "queued": 0,
            "sent": 0,
            "failed": 0,
            "last_success_at": None,
            "last_error": None,
            "last_error_at": None,
        }
        self._q: queue.Queue = queue.Queue(maxsize=20000)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "AuditForwarder":
        return cls(dict(os.environ))

    @property
    def enabled(self) -> bool:
        return bool(self.http_url or self.syslog_target)

    def healthy(self, max_age_s: int = 300) -> bool:
        if not self.enabled:
            return False
        ts = self.stats.get("last_success_at")
        if not ts:
            return False
        try:
            last = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            return False
        return (dt.datetime.now(dt.timezone.utc) - last).total_seconds() <= max_age_s

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "http": self.http_url,
            "syslog": self.syslog_target,
            "healthy": self.healthy(),
            **self.stats,
        }

    def forward(self, entry: dict) -> None:
        if not self.enabled:
            return
        try:
            self._q.put_nowait(dict(entry))
            self.stats["queued"] += 1
        except queue.Full:
            self.stats["failed"] += 1
            return
        self._ensure_worker()

    def flush(self, timeout: float = 3.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline and not self._q.empty():
            time.sleep(0.05)

    def close(self, timeout: float = 2.0) -> None:
        self._stop.set()
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        with self._lock:
            t = self._thread
        if t and t.is_alive():
            t.join(timeout)

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="dlp-audit-forward", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            self._deliver(item)

    def _deliver(self, entry: dict) -> None:
        body = {"type": "dlp_audit", **entry}
        for attempt in range(3):
            try:
                if self.http_url:
                    self._post(self.http_url, body)
                elif self.syslog_target:
                    u = urlparse(self.syslog_target)
                    host = u.hostname or "127.0.0.1"
                    port = u.port or (6514 if self.syslog_tls else 514)
                    _syslog_rfc5424(json.dumps(body, default=str), host, port, self.syslog_tls, self.syslog_ca)
                self.stats["sent"] += 1
                self.stats["last_success_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
                return
            except Exception as e:  # noqa: BLE001
                if attempt == 2:
                    self.stats["failed"] += 1
                    self.stats["last_error"] = str(e)[:300]
                    self.stats["last_error_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
                    log.warning("audit forward failed", extra={"fields": {"error": str(e)[:200]}})
                time.sleep(0.4 * (2**attempt))