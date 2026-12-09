#!/usr/bin/env python3
"""Mixed HTTP load for production-readiness CI: ingest, incidents list, dlpd /api/enforce/decide.

Runs ~2 minutes by default. Prints JSON metrics (RPS, latency percentiles, error rate) on stdout.
Only localhost targets unless --allow-remote.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CARD = "card 4111111111111111 exp 12/28"
CLEAN = "weekly status update for the team"


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    vs = sorted(vals)
    k = (len(vs) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(vs) - 1)
    return vs[f] + (vs[c] - vs[f]) * (k - f)


class Metrics:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ok = 0
        self.err = 0
        self.lat_ms: list[float] = []

    def record(self, ok: bool, ms: float) -> None:
        with self.lock:
            if ok:
                self.ok += 1
                self.lat_ms.append(ms)
            else:
                self.err += 1

    def snapshot(self) -> dict:
        with self.lock:
            total = self.ok + self.err
            return {
                "requests": total,
                "ok": self.ok,
                "errors": self.err,
                "error_rate": round(self.err / total, 4) if total else 0.0,
                "rps": round(total / max(self._elapsed, 0.001), 2),
                "p50_ms": round(_pct(self.lat_ms, 50), 2),
                "p95_ms": round(_pct(self.lat_ms, 95), 2),
                "p99_ms": round(_pct(self.lat_ms, 99), 2),
            }

    _elapsed = 1.0

    def set_elapsed(self, s: float) -> None:
        self._elapsed = max(s, 0.001)


def _req(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[bool, float]:
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read()
        return r.status < 400, (time.perf_counter() - t0) * 1000
    except urllib.error.HTTPError as e:
        return False, (time.perf_counter() - t0) * 1000
    except OSError:
        return False, (time.perf_counter() - t0) * 1000


def worker(
    base: str,
    dlpd: str,
    token: str,
    human_token: str,
    metrics: Metrics,
    stop: threading.Event,
    rng: random.Random,
) -> None:
    ingest_h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    api_h = {"Authorization": f"Bearer {human_token}"}
    decide_h = {**ingest_h}
    while not stop.is_set():
        roll = rng.random()
        if roll < 0.5:
            body = json.dumps({
                "type": "file_copy",
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "user": "load@acme.example",
                "host": "LOAD-HOST",
                "device": {"vid": "0781", "pid": "5581", "serial": "LOAD", "kind": "usb_mass_storage"},
                "dst_path": "E:/doc.txt",
                "content": CLEAN if rng.random() < 0.9 else CARD,
            }).encode()
            ok, ms = _req("POST", base + "/api/ingest/endpoint", ingest_h, body, 30)
        elif roll < 0.8:
            ok, ms = _req("GET", base + "/api/incidents?limit=20", api_h, None, 30)
        else:
            body = json.dumps({
                "channel": "network",
                "event_type": "http_upload",
                "content_text": CLEAN,
                "attributes": {"url": "https://files.example.net/upload"},
            }).encode()
            ok, ms = _req("POST", dlpd + "/api/enforce/decide", decide_h, body, 15)
        metrics.record(ok, ms)


def run_load(
    base: str,
    dlpd: str,
    token: str,
    human_token: str,
    duration_s: float,
    workers: int,
) -> dict:
    m = Metrics()
    stop = threading.Event()
    threads = []
    for i in range(workers):
        th = threading.Thread(
            target=worker,
            args=(base, dlpd, token, human_token, m, stop, random.Random(i + 7)),
            daemon=True,
        )
        threads.append(th)
        th.start()
    t0 = time.perf_counter()
    time.sleep(duration_s)
    stop.set()
    for th in threads:
        th.join(timeout=5)
    m.set_elapsed(time.perf_counter() - t0)
    return m.snapshot()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--dlpd", default="http://127.0.0.1:8081")
    ap.add_argument("--token", default=os.environ.get("DLP_LOAD_TOKEN", ""))
    ap.add_argument("--human-token", default=os.environ.get("DLP_LOAD_HUMAN_TOKEN", ""))
    ap.add_argument("--duration", type=float, default=120)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--max-error-rate", type=float, default=0.01)
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args()
    host = urlparse(args.base).hostname
    if not args.allow_remote and host not in ("127.0.0.1", "localhost"):
        print("refusing non-local base URL (use --allow-remote)", file=sys.stderr)
        return 2
    if not args.token or not args.human_token:
        print("DLP_LOAD_TOKEN and DLP_LOAD_HUMAN_TOKEN required", file=sys.stderr)
        return 2
    snap = run_load(args.base, args.dlpd, args.token, args.human_token, args.duration, args.workers)
    out = {"phase": "steady", **snap}
    print("MIXED_LOAD_METRICS", json.dumps(out))
    sys.stdout.flush()
    return 0 if snap["error_rate"] <= args.max_error_rate else 1


if __name__ == "__main__":
    raise SystemExit(main())