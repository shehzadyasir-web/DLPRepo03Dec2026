"""Dev/demo: keep synthetic agent fleet heartbeating except intentionally stale agents."""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

from .store import utcnow

_INTERVAL_S = 45
_EXCLUDE = frozenset({"win-stale-010"})


class DemoHeartbeatService:
    def __init__(self, agents_svc: Any, *, enabled: bool):
        self._agents = agents_svc
        self._enabled = enabled and os.environ.get("DLP_DEV_MODE", "0") == "1"
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self._enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="demo-heartbeat", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()

    def tick(self) -> int:
        """One heartbeat pass (for tests with fake clock)."""
        if not self._enabled:
            return 0
        now = utcnow()
        rows = self._agents.db.execute(
            "SELECT agent_id, host, protection FROM agents WHERE status = 'active' ORDER BY agent_id",
        )
        n = 0
        for r in rows or []:
            aid = r["agent_id"]
            if aid in _EXCLUDE:
                continue
            try:
                prot = json.loads(r.get("protection") or "{}")
            except (json.JSONDecodeError, TypeError):
                prot = {}
            if not prot.get("demo_fleet"):
                continue
            host = r["host"]
            self._agents.heartbeat({
                "agent_id": aid,
                "host": host,
                "os": "windows",
                "arch": "amd64",
                "version": "1.2.0-demo",
                "user": f"demo@{host.lower()}",
                "queue_depth": 0,
                "protection": {"service_protected": True, "demo_simulated_heartbeat": True},
                "run_mode": "installed-service",
                "policy": {"serial": 12, "version": "42", "fetched_at": now},
            }, "demo-heartbeat-sim")
            n += 1
        return n

    def _loop(self) -> None:
        while not self._stop.wait(_INTERVAL_S):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                pass