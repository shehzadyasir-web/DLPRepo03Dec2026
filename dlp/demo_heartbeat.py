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
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def tick(self) -> int:
        """One heartbeat pass (for tests with fake clock)."""
        if not self._enabled:
            return 0
        now = utcnow()
        fleet = "demo_fleet IS TRUE" if self._agents.db.dialect == "postgresql" else "demo_fleet = 1"
        rows = self._agents.db.execute(
            f"SELECT agent_id, host, os, arch, version, protection, demo_fleet FROM agents "
            f"WHERE status = 'active' AND {fleet} ORDER BY agent_id",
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
            prot = {**prot, "demo_fleet": True, "service_protected": True, "demo_simulated_heartbeat": True}
            host = r["host"]
            osn = str(r.get("os") or "windows")
            arch = str(r.get("arch") or "amd64")
            ver = str(r.get("version") or "1.2.0-demo")
            pol_serial, pol_ver = self._agents.policy_serial()
            self._agents.heartbeat({
                "agent_id": aid,
                "host": host,
                "os": osn,
                "arch": arch,
                "version": ver,
                "user": f"demo@{host.lower()}",
                "queue_depth": 0,
                "protection": prot,
                "run_mode": "installed-service",
                "policy": {"serial": pol_serial, "version": str(pol_ver or ""), "fetched_at": now},
            }, "demo-heartbeat-sim")
            n += 1
        return n

    def _loop(self) -> None:
        while not self._stop.wait(_INTERVAL_S):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                pass