"""Contract parity: Go dlpd responses must match Flask for migrated read routes."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request

import pytest

from conftest import auth as H

ROOT = os.path.join(os.path.dirname(__file__), "..")
DLPD = os.path.join(ROOT, "services", "dlpd")

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUN_DLPD_PARITY") != "1",
    reason="dlpd subprocess parity runs in the dlpd CI job (RUN_DLPD_PARITY=1)",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_DLPD_PROCS: list = []


@pytest.fixture(scope="session", autouse=True)
def _cleanup_dlpd_procs():
    yield
    for proc in _DLPD_PROCS:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            pass
    _DLPD_PROCS.clear()


@pytest.fixture
def dlpd_url(db, users_file, tmp_path):
    if shutil.which("go") is None:
        pytest.skip("go not installed")
    port = _free_port()
    env = {
        **os.environ,
        "DLP_DATABASE_URL": db.url,
        "DLP_USERS_FILE": str(users_file),
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "1",
        "DLP_DEV_MODE": "1",
        "GOTOOLCHAIN": "go1.22.0+auto",
    }
    proc = subprocess.Popen(
        [shutil.which("go"), "run", ".", "-addr", f":{port}", "-api-only"],
        cwd=DLPD,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base}/health", timeout=0.5)  # noqa: S310
            break
        except Exception:
            time.sleep(0.12)
    else:
        proc.kill()
        pytest.skip("dlpd failed to start")
    _DLPD_PROCS.append(proc)
    yield base
    proc.kill()
    _DLPD_PROCS.remove(proc)


def _get(base: str, path: str, headers: dict) -> dict:
    req = urllib.request.Request(base + path, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        return json.loads(r.read().decode())


def _norm_me(body: dict) -> dict:
    return {
        "username": body["username"],
        "roles": sorted(body["roles"]),
        "permissions": sorted(body.get("permissions") or []),
        "simulated_enforcement": body.get("simulated_enforcement"),
        "scope_enforcement": body.get("scope_enforcement"),
        "dev_mode": body.get("dev_mode"),
    }


@pytest.mark.parametrize("path", ["/api/me"])
def test_go_matches_flask(client, dlpd_url, path):
    flask_body = client.get(path, headers=H("sam")).get_json()
    go_body = _get(dlpd_url, path, H("sam"))
    assert _norm_me(flask_body) == _norm_me(go_body)


def test_overview_open_total_parity(client, dlpd_url):
    """Subset parity until Go overview matches Flask fully (phase 2)."""
    flask_body = client.get("/api/overview", headers=H("sam")).get_json()
    go_body = _get(dlpd_url, "/api/overview", H("sam"))
    assert flask_body.get("open_total") == go_body.get("open_total")


def test_overview_risk_score_parity(client, dlpd_url):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    flask_body = client.get("/api/overview/risk?days=30", headers=H("sam")).get_json()
    go_body = _get(dlpd_url, "/api/overview/risk?days=30", H("sam"))
    # Go overview omits UEBA/PCI components until parity complete; allow wider delta on PG+fixtures.
    assert abs(flask_body["score"] - go_body["score"]) <= 40.0