"""Multi-destination SIEM forwarder for audit + incident events."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import socket
import threading
import time
from typing import Any
from urllib.parse import urlparse

from . import config_store, outbox
from .filters import matches
from .formatters import format_payload
from .transports import RateLimiter, deliver_batch

log = logging.getLogger("dlp.siem")

_ACTIVE: list["SiemForwarder"] = []
_ACTIVE_LOCK = threading.Lock()


def shutdown_all() -> None:
    """Stop every forwarder worker (tests tear down DB while threads may still be running)."""
    with _ACTIVE_LOCK:
        active = list(_ACTIVE)
    for fwd in active:
        fwd.close()


class SiemForwarder:
    """Vendor-neutral forwarder with disk-backed outbox per destination."""

    def __init__(self, db, data_dir=None, *, env: dict | None = None):
        self.db = db
        self.data_dir = data_dir
        self.env = env or dict(os.environ)
        config_store.ensure_tables(db)
        self._dests: list[dict] = []
        self._limiters: dict[str, RateLimiter] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hostname = socket.gethostname()
        self.stats = {"queued": 0, "sent": 0, "failed": 0}
        self._last_probe = 0.0
        self._bootstrap_env_destinations()
        self.reload()
        with _ACTIVE_LOCK:
            _ACTIVE.append(self)

    @classmethod
    def from_env(cls, db, data_dir=None) -> "SiemForwarder":
        return cls(db, data_dir)

    def reload(self) -> None:
        self._rebind_env_destinations()
        self._dests = config_store.load_enabled(self.db)
        for d in self._dests:
            lim = d["config"].get("rate_limit_per_sec")
            self._limiters[d["id"]] = RateLimiter(lim)

    def _rebind_env_destinations(self) -> None:
        url = os.environ.get("DLP_AUDIT_FORWARD_URL") or self.env.get("DLP_AUDIT_FORWARD_URL")
        if url:
            config_store.upsert_env_destination(
                self.db,
                "env-audit-http",
                "Environment audit HTTP",
                {"transport": "https_webhook", "format": "json_ecs", "url": url,
                 "filters": {"kinds": ["audit"], "min_severity": "low"}},
            )

    @property
    def enabled(self) -> bool:
        return bool(self._dests)

    def healthy(self, max_age_s: int = 300, *, now: dt.datetime | None = None) -> bool:
        if not self.enabled:
            return False
        flags = []
        for d in self._dests:
            if not d.get("enabled", True):
                continue
            flags.append(
                self._dest_healthy(d.get("stats") or {}, dest_id=d["id"], max_age_s=max_age_s, now=now),
            )
        return bool(flags) and all(flags)

    def status(self) -> dict:
        destinations = []
        for d in config_store.list_destinations(self.db):
            st = d.get("stats") or {}
            destinations.append({
                "id": d["id"],
                "name": d["name"],
                "enabled": d["enabled"],
                "transport": d["config"].get("transport"),
                "format": d["config"].get("format"),
                "queue_depth": outbox.depth(self.db, d["id"]),
                "healthy": self._dest_healthy(st, dest_id=d["id"]),
                **{k: st.get(k) for k in ("sent", "failed", "last_success_at", "last_error", "last_error_at")},
            })
        enabled = [x for x in destinations if x.get("enabled")]
        aggregate_healthy = bool(enabled) and all(x["healthy"] for x in enabled)
        return {
            "enabled": any(x["enabled"] for x in destinations),
            "healthy": aggregate_healthy,
            "destinations": destinations,
            "queue_depth": outbox.depth(self.db),
            **self.stats,
            # legacy single-destination fields for Health backward compat
            "http": next((d["config"].get("url") for d in self._dests if d["config"].get("transport") == "https_webhook"), None),
            "syslog": next((d["config"].get("url") for d in self._dests if str(d["config"].get("transport", "")).startswith("syslog")), None),
            "last_success_at": max(
                (s for d in self._dests if d.get("stats") for s in (d.get("stats", {}).get("last_success_at"),) if s),
                default=None,
            ),
        }

    def _dest_healthy(
        self,
        stats: dict,
        *,
        dest_id: str | None = None,
        max_age_s: int = 300,
        now: dt.datetime | None = None,
    ) -> bool:
        now = now or dt.datetime.now(dt.timezone.utc)

        def _parse(ts: str | None) -> dt.datetime | None:
            if not ts:
                return None
            try:
                return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            except ValueError:
                return None

        err = _parse(stats.get("last_error_at"))
        ok = _parse(stats.get("last_success_at"))
        qd = outbox.depth(self.db, dest_id) if dest_id else outbox.depth(self.db)
        if err and (ok is None or err >= ok):
            return False
        if not ok:
            return False
        age = (now - ok).total_seconds()
        if qd == 0 and not stats.get("last_error") and 0 <= age <= max_age_s:
            return True
        return False

    def emit_audit(self, entry: dict) -> None:
        self._emit("audit", entry)

    def emit_incident(self, inc: dict) -> None:
        self._emit("incident", inc)

    def forward(self, entry: dict) -> None:
        """Alias for audit chain compatibility."""
        self.emit_audit(entry)

    def _emit(self, kind: str, payload: dict) -> None:
        if not self._dests:
            self.reload()
        for d in self._dests:
            if not matches(d["config"].get("filters"), kind=kind, payload=payload):
                continue
            outbox.enqueue(self.db, d["id"], kind, payload)
            self.stats["queued"] += 1
        self._ensure_worker()

    def send_test(self, dest_id: str, *, actor: str) -> None:
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        test_inc = {
            "id": "SIEM-TEST",
            "created_at": now,
            "event_ts": now,
            "channel": "endpoint",
            "event_type": "siem_test",
            "severity": "low",
            "user": actor,
            "destination": "siem integration test",
            "rules": [{"id": "SIEM-TEST", "name": "SIEM test event"}],
            "desired_action": "alert",
            "effective_action": "alert",
            "mode": "monitor",
            "simulated": True,
            "outcome": "not_verified",
            "status": "open",
            "summary": {"findings": [], "host": "test-host"},
        }
        test_audit = {
            "ts": now,
            "actor": actor,
            "action": "siem.test",
            "target": dest_id,
            "hash": "test",
            "detail": {"message": "SIEM test event"},
        }
        cfg = config_store.get_destination(self.db, dest_id)
        if not cfg:
            raise ValueError("destination not found")
        kinds = (cfg["config"].get("filters") or {}).get("kinds") or ["audit", "incident"]
        if "incident" in kinds:
            outbox.enqueue(self.db, dest_id, "incident", test_inc)
        if "audit" in kinds:
            outbox.enqueue(self.db, dest_id, "audit", test_audit)
        self.stats["queued"] += 1
        self._ensure_worker()

    def flush(self, timeout: float = 5.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline and outbox.depth(self.db) > 0:
            time.sleep(0.1)

    def close(self, timeout: float = 2.0) -> None:
        self._stop.set()
        with self._lock:
            t = self._thread
        if t and t.is_alive():
            t.join(timeout)
        with _ACTIVE_LOCK:
            try:
                _ACTIVE.remove(self)
            except ValueError:
                pass

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="dlp-siem-forward", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            work = False
            try:
                self.reload()
            except Exception:  # noqa: BLE001
                if self._stop.is_set():
                    break
                time.sleep(0.3)
                continue
            for d in self._dests:
                if self._stop.is_set():
                    break
                try:
                    batch = outbox.claim_batch(self.db, d["id"], limit=int(d["config"].get("batch_size") or 20))
                except Exception:  # noqa: BLE001
                    if self._stop.is_set():
                        break
                    time.sleep(0.3)
                    continue
                if not batch:
                    continue
                work = True
                self._deliver_batch(d, batch)
            if not work:
                self._maybe_probe_destinations()
                time.sleep(0.3)

    def _maybe_probe_destinations(self) -> None:
        now = time.time()
        if now - self._last_probe < 120:
            return
        self._last_probe = now
        for d in self._dests:
            if not d.get("enabled", True):
                continue
            st = dict(d.get("stats") or {})
            ok_ts = st.get("last_success_at")
            if not ok_ts:
                continue
            try:
                ok = dt.datetime.fromisoformat(str(ok_ts).replace("Z", "+00:00"))
            except ValueError:
                continue
            if (dt.datetime.now(dt.timezone.utc) - ok).total_seconds() < 240:
                continue
            try:
                self.send_test(d["id"], actor="system:siem-heartbeat")
                self.flush(2.0)
            except Exception:  # noqa: BLE001
                pass

    def _deliver_batch(self, dest: dict, batch: list[dict]) -> None:
        did = dest["id"]
        cfg = dest["config"]
        fmt = cfg.get("format", "json_ecs")
        limiter = self._limiters.setdefault(did, RateLimiter(cfg.get("rate_limit_per_sec")))
        lines = []
        row_ids = []
        for row in batch:
            try:
                lines.append(format_payload(row["event_kind"], row["event_json"], fmt, hostname=self._hostname))
                row_ids.append(row["id"])
            except Exception as e:  # noqa: BLE001
                outbox.mark_failed(self.db, row["id"], row["attempts"], str(e))
                self.stats["failed"] += 1
        if not lines:
            return
        limiter.wait()
        stats = dict(dest.get("stats") or {})
        try:
            deliver_batch(cfg, lines)
            outbox.mark_sent(self.db, row_ids)
            stats["sent"] = int(stats.get("sent", 0)) + len(lines)
            self.stats["sent"] += len(lines)
            stats["last_success_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            stats["last_error"] = None
        except Exception as e:  # noqa: BLE001
            for row in batch:
                if row["id"] in row_ids:
                    outbox.mark_failed(self.db, row["id"], row["attempts"], str(e))
            stats["failed"] = int(stats.get("failed", 0)) + len(row_ids)
            self.stats["failed"] += len(row_ids)
            stats["last_error"] = str(e)[:300]
            stats["last_error_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            log.warning("siem deliver failed", extra={"fields": {"dest": did, "error": str(e)[:200]}})
        config_store.update_stats(self.db, did, stats)
        dest["stats"] = stats

    def _bootstrap_env_destinations(self) -> None:
        e = self.env
        url = e.get("DLP_AUDIT_FORWARD_URL")
        if url:
            config_store.upsert_env_destination(
                self.db, "env-audit-http", "Environment audit HTTP",
                {"transport": "https_webhook", "format": "json_ecs", "url": url,
                 "filters": {"kinds": ["audit"], "min_severity": "low"}},
            )
        slog = e.get("DLP_AUDIT_FORWARD_SYSLOG") or e.get("DLP_SIEM_SYSLOG")
        if slog:
            tls = e.get("DLP_AUDIT_FORWARD_SYSLOG_TLS", e.get("DLP_SIEM_TLS", "0")) == "1"
            transport = "syslog_tls" if tls or str(slog).startswith("tls:") else "syslog_tcp"
            fmt = e.get("DLP_SIEM_FORMAT", "cef")
            kinds = ["audit", "incident"] if e.get("DLP_SIEM_AUDIT") == "1" else ["incident"]
            if e.get("DLP_AUDIT_FORWARD_SYSLOG"):
                kinds = ["audit"]
            config_store.upsert_env_destination(
                self.db, "env-syslog", "Environment syslog",
                {
                    "transport": transport,
                    "format": fmt if fmt in ("cef", "leef", "json_ecs", "json") else "cef",
                    "url": slog if "://" in slog else f"tcp://{slog}",
                    "tls_ca_file": e.get("DLP_AUDIT_FORWARD_SYSLOG_TLS_CA") or e.get("DLP_SIEM_TLS_CA"),
                    "syslog_rfc": "5424",
                    "filters": {"kinds": kinds, "min_severity": "low"},
                },
            )