#!/usr/bin/env python3
"""Agent fleet simulator: load-test the server with many synthetic endpoint agents.

Each simulated agent does what the real agent does on every cycle: a heartbeat, a policy-bundle fetch and
an upload of a batch of endpoint events (mostly clean files, some with synthetic card numbers / national
IDs so the detection engine and incident writes are exercised too). All data is synthetic.

    # against a running server (dev token with the ingest permission, e.g. the 'svc' demo user)
    DLP_LOAD_TOKEN=... python scripts/load_test.py --url http://127.0.0.1:8080 --agents 200 --cycles 5
    # without a server: in-process app on a throw-away SQLite database
    python scripts/load_test.py --in-process --agents 50 --cycles 3

Prints request counts, error counts and latency percentiles per request kind, and exits non-zero if the
error rate or the p95 latency exceeds the limits given (--max-error-rate, --max-p95-ms).
Only localhost targets are allowed unless --allow-remote is given: never point this at production without
the owner's approval.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CLEAN = ["meeting notes for the quarterly review", "draft architecture diagram v3", "holiday rota",
         "printer driver readme", "team lunch menu"]
SENSITIVE = ["card 4111 1111 1111 1111 exp 12/28", "SSN 219-09-9999", "5555-5555-5555-4444 refund"]


def event(agent: int, cycle: int, n: int, hot: bool) -> dict:
    return {"type": "file_copy", "id": f"LT-{agent:05d}-{cycle:03d}-{n:03d}",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "user": f"load{agent:05d}@acme.example",
            "groups": ["loadtest"], "host": f"LT-{agent:05d}", "os": "windows",
            "device": {"vid": "0781", "pid": "5581", "serial": f"LT-{agent:05d}", "vendor": "SanDisk",
                       "product": "Ultra", "kind": "usb_mass_storage"},
            "src_path": f"C:/Users/load/doc{n}.txt", "dst_path": f"E:/doc{n}.txt", "size": 64, "sha256": None,
            "labels": [], "encrypted": False, "content": random.choice(SENSITIVE if hot else CLEAN)}


class Http:
    def __init__(self, base: str, token: str):
        self.base, self.token = base.rstrip("/"), token

    def __call__(self, method: str, path: str, body: bytes | None = None, ctype: str = "application/json") -> int:
        req = urllib.request.Request(self.base + path, data=body, method=method,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": ctype})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                r.read()
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except OSError:
            return 0


class InProcess:
    """The Flask test client against a throw-away SQLite database (no network)."""
    def __init__(self):
        import yaml
        from dlp.app import create_app
        from dlp.rbac import token_hash
        self.tmp = tempfile.mkdtemp(prefix="dlp-load-")
        t = Path(self.tmp)
        (t / "users.yaml").write_text(yaml.safe_dump({"users": {"svc": {"roles": ["ingest_service"],
                                                                         "token_sha256": token_hash("tok-load")}}}))
        self.app = create_app(f"sqlite:///{t / 'load.sqlite3'}", t / "users.yaml", t / "data", dev_mode=True)
        self.lock = threading.Lock()                 # SQLite: one writer at a time, as with a single worker

    def __call__(self, method, path, body=None, ctype="application/json"):
        with self.lock, self.app.test_client() as c:
            r = c.open(path, method=method, data=body, content_type=ctype,
                       headers={"Authorization": "Bearer tok-load"})
            return r.status_code


def run(call, agents: int, cycles: int, events: int, hot_ratio: float, workers: int) -> dict:
    lat: dict[str, list[float]] = {"heartbeat": [], "policy": [], "ingest": []}
    errors: dict[str, int] = {k: 0 for k in lat}
    lock = threading.Lock()

    def timed(kind, *a, **k):
        t0 = time.perf_counter()
        status = call(*a, **k)
        ms = (time.perf_counter() - t0) * 1000
        with lock:
            lat[kind].append(ms)
            if not 200 <= status < 300:
                errors[kind] += 1

    def agent_cycle(a: int, c: int):
        hb = {"agent_id": f"ag-load{a:011d}", "host": f"LT-{a:05d}", "os": "windows", "arch": "amd64",
              "version": "1.2.18", "user": f"load{a:05d}@acme.example",
              "protection": {"service_protected": True, "files_protected": True, "config_protected": True}}
        timed("heartbeat", "POST", "/api/agent/heartbeat", json.dumps(hb).encode())
        timed("policy", "GET", "/api/agent/policy")
        batch = "\n".join(json.dumps(event(a, c, n, random.random() < hot_ratio)) for n in range(events))
        timed("ingest", "POST", "/api/ingest/endpoint", batch.encode(), "application/x-ndjson")

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for c in range(cycles):
            list(pool.map(lambda a: agent_cycle(a, c), range(agents)))
    wall = time.perf_counter() - t0

    def pct(v, p):
        return round(sorted(v)[min(len(v) - 1, int(len(v) * p))], 1) if v else None

    total = sum(len(v) for v in lat.values())
    return {"agents": agents, "cycles": cycles, "events_per_cycle": events, "requests": total,
            "events_sent": agents * cycles * events, "wall_seconds": round(wall, 2),
            "requests_per_second": round(total / wall, 1) if wall else None,
            "error_rate": round(sum(errors.values()) / total, 4) if total else 0,
            "by_kind": {k: {"n": len(v), "errors": errors[k], "p50_ms": pct(v, .5), "p95_ms": pct(v, .95),
                            "p99_ms": pct(v, .99), "mean_ms": round(statistics.fmean(v), 1) if v else None}
                        for k, v in lat.items()}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--in-process", action="store_true", help="no server: in-process app, throw-away SQLite")
    ap.add_argument("--agents", type=int, default=50)
    ap.add_argument("--cycles", type=int, default=3)
    ap.add_argument("--events", type=int, default=5, help="events per agent per cycle")
    ap.add_argument("--hot-ratio", type=float, default=0.1, help="share of events with synthetic sensitive data")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--max-error-rate", type=float, default=0.0)
    ap.add_argument("--max-p95-ms", type=float, default=0, help="0 = no latency limit")
    ap.add_argument("--allow-remote", action="store_true")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv)
    random.seed(a.seed)
    if a.in_process:
        call = InProcess()
    else:
        host = urlparse(a.url).hostname or ""
        if host not in ("127.0.0.1", "localhost", "::1") and not a.allow_remote:
            raise SystemExit(f"refusing non-local target {host}: pass --allow-remote (and have the owner's approval)")
        token = os.environ.get("DLP_LOAD_TOKEN")
        if not token:
            raise SystemExit("set DLP_LOAD_TOKEN to a token with the ingest permission")
        call = Http(a.url, token)
    res = run(call, a.agents, a.cycles, a.events, a.hot_ratio, a.workers)
    print(json.dumps(res, indent=2))
    worst_p95 = max((v["p95_ms"] or 0) for v in res["by_kind"].values())
    if res["error_rate"] > a.max_error_rate or (a.max_p95_ms and worst_p95 > a.max_p95_ms):
        print("FAILED limits", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
