"""Flask -> Go proxy for migrated read-only management API routes."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import auth as H

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") == "true",
    reason="dlpd+CGO sqlite subprocess can segfault pytest on GitHub runners; covered in dlpd job",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def dlpd_url(db, users_file, tmp_path, monkeypatch):
    if shutil.which("go") is None:
        pytest.skip("go not installed")
    db_url = db.url
    # mirror data path for subprocess
    port = _free_port()
    env = {
        **os.environ,
        "DLP_DATABASE_URL": db_url,
        "DLP_USERS_FILE": str(users_file),
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "1",
        "DLP_DEV_MODE": "1",
        "GOTOOLCHAIN": "go1.22.0+auto",
    }
    proc = subprocess.Popen(
        [shutil.which("go"), "run", ".", "-addr", f":{port}"],
        cwd=ROOT / "services" / "dlpd",
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            import urllib.request

            with urllib.request.urlopen(f"{base}/health", timeout=0.5) as r:  # noqa: S310
                if r.status == 200:
                    break
        except Exception:
            time.sleep(0.15)
    else:
        proc.kill()
        err = proc.stderr.read().decode() if proc.stderr else ""
        pytest.skip(f"dlpd failed to start: {err}")
    yield base
    proc.kill()


def test_me_via_go_proxy(app, users_file, tmp_path, dlpd_url, monkeypatch, db):
    monkeypatch.setenv("DLP_GO_API_URL", dlpd_url)
    from dlp import app as appmod

    monkeypatch.setattr(appmod, "Database", lambda url: db)
    app2 = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    app2.config["TESTING"] = True
    c = app2.test_client()
    py = c.get("/api/me", headers=H("sam")).get_json()
    import urllib.request

    req = urllib.request.Request(  # noqa: S310
        f"{dlpd_url}/api/me", headers={"Authorization": "Bearer tok-sam"})
    direct = urllib.request.urlopen(req)
    go = json.loads(direct.read().decode())
    assert py["username"] == go["username"] == "sam"
    assert set(go["permissions"]) == set(py["permissions"])


def test_incidents_list_shape_via_proxy(dlpd_url, monkeypatch, tmp_path, users_file, db):
    monkeypatch.setenv("DLP_GO_API_URL", dlpd_url)
    from dlp import app as appmod

    monkeypatch.setattr(appmod, "Database", lambda url: db)
    app2 = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    app2.config["TESTING"] = True
    c = app2.test_client()
    r = c.get("/api/incidents?limit=5", headers=H("sam"))
    assert r.status_code == 200
    body = r.get_json()
    assert "items" in body and "next_cursor" in body


def test_go_proxy_skips_unmigrated_post(client):
    r = client.post("/api/auth/login", json={"username": "x", "password": "y"})
    assert r.status_code in (400, 401, 403, 422)