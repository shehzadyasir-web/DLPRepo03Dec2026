"""Server-side log tail + integrity (PCI 10.x / 3.x). PDPA: no keystroke capture; only configured log paths."""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .detectors import detect_credentials, detect_credit_card, detect_my_mykad

SCAN_CHUNK = 256 << 10
STATE_FILE = "log_monitor.json"
PAN = "4111111111111111"


class LogMonitorService:
    def __init__(self, store, policy_lookup, data_dir: Path, *, ingest_cb):
        self.store = store
        self.policy_lookup = policy_lookup
        self.data_dir = Path(data_dir)
        self.ingest_cb = ingest_cb
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_path = self.data_dir / STATE_FILE
        self._state: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if self._state_path.is_file():
            try:
                self._state = json.loads(self._state_path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                self._state = {}

    def _save(self) -> None:
        self._state_path.write_text(json.dumps(self._state), encoding="utf-8")

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="dlp-log-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _cfg(self) -> dict:
        pol = self.policy_lookup() if self.policy_lookup else None
        if isinstance(pol, tuple):
            pol = pol[0]
        raw = (getattr(pol, "raw", None) or {}) if pol else {}
        ep = raw.get("endpoint") or {}
        lm = ep.get("log_monitor") or {}
        return {
            "enabled": bool(lm.get("enabled", False)),
            "integrity": bool(lm.get("integrity_enabled", lm.get("enabled", False))),
            "paths": list(lm.get("paths") or []),
            "excludes": [x.lower() for x in (lm.get("excludes") or [])],
        }

    def _paths(self, cfg: dict) -> list[Path]:
        paths = cfg["paths"] or [str(self.data_dir / "audit.log"), "/var/log/syslog"]
        out: list[Path] = []
        for p in paths:
            p = os.path.expandvars(p.strip())
            if not p:
                continue
            if "*" in p:
                import glob

                out.extend(Path(x) for x in glob.glob(p))
            else:
                out.append(Path(p))
        return out

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                pass
            self._stop.wait(5)

    def tick(self) -> None:
        cfg = self._cfg()
        if not cfg["enabled"] and not cfg["integrity"]:
            return
        budget = SCAN_CHUNK
        for path in self._paths(cfg):
            if budget <= 0:
                break
            if any(x in str(path).lower() for x in cfg["excludes"]):
                continue
            if not path.is_file():
                continue
            budget -= self._scan_file(path, cfg, budget)

    def _scan_file(self, path: Path, cfg: dict, budget: int) -> int:
        st = path.stat()
        key = str(path.resolve())
        prev = self._state.get(key, {})
        off = int(prev.get("offset", 0))
        ino = int(getattr(st, "st_ino", 0) or 0)
        if cfg["integrity"] and prev:
            if ino and prev.get("inode") and ino != prev["inode"]:
                self._tamper(f"watched log replaced (inode change): {path}")
                off = 0
            elif st.st_size < int(prev.get("size", 0)):
                self._tamper(f"watched log truncated: {path}")
                off = 0
            elif st.st_size == 0 and int(prev.get("size", 0)) > 0:
                self._tamper(f"watched log cleared: {path}")
                off = 0
        if off > st.st_size:
            off = 0
        used = 0
        line_no = int(prev.get("line", 0))
        with path.open("rb") as fh:
            fh.seek(off)
            while used < budget:
                raw = fh.readline()
                if not raw:
                    break
                used += len(raw)
                line_no += 1
                if not cfg["enabled"]:
                    continue
                line = raw.decode("utf-8", "replace").rstrip("\n\r")
                hit = self._sensitive(line)
                if hit:
                    masked, kind = hit
                    self.ingest_cb(path, line_no, masked, kind)
        self._state[key] = {"offset": off + used, "size": st.st_size, "inode": ino, "line": line_no,
                            "mtime_ns": st.st_mtime_ns}
        self._save()
        return used

    def _sensitive(self, line: str) -> tuple[str, str] | None:
        if detect_credit_card(line):
            return self._mask_pan(line), "pci_card"
        if detect_my_mykad(line):
            return line[:4] + "…" + line[-2:], "my_mykad"
        if detect_credentials(line):
            return line[:4] + "…" + line[-2:], "credentials"
        return None

    @staticmethod
    def _mask_pan(line: str) -> str:
        out = line
        for pan in detect_credit_card(line):
            d = "".join(c for c in pan if c.isdigit())
            if len(d) >= 4:
                out = out.replace(pan, "*" * (len(pan) - 4) + d[-4:])
        return out

    def _tamper(self, detail: str) -> None:
        self.store.audit("log-monitor", "agent.tamper", "server", kind="log_integrity", detail=detail[:500])