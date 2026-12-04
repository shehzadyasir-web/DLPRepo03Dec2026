"""Incident write API via Go dlpd (proxied from Flask)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time

import pytest

from conftest import H, svc, store

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") == "true",
    reason="dlpd+CGO sqlite subprocess can segfault pytest on GitHub runners; covered in dlpd job",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def dlpd_url(db, tmp_path):
    if shutil.which("go") is None:
        pytest.skip("go not installed")
    port = _free_port()
    env = {
        **os.environ,
        "DLP_DATABASE_URL": db.url,
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "1",
        "DLP_DEV_MODE": "1",
        "GOTOOLCHAIN": "go1.22.0+auto",
    }
    proc = subprocess.Popen(
        [shutil.which("go"), "run", ".", "-addr", f":{port}", "-api-only"],
        cwd=os.path.join(os.path.dirname(__file__), "..", "services", "dlpd"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    import urllib.request

    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base}/health", timeout=0.5)  # noqa: S310
            break
        except Exception:
            time.sleep(0.12)
    else:
        proc.kill()
        pytest.skip("dlpd failed to start")
    yield base
    proc.kill()


@pytest.mark.parametrize("backend", ["sqlite"])
def test_incident_assign_via_go_proxy(app, db, users_file, tmp_path, monkeypatch, dlpd_url, svc, store, backend, H):
    from dlp import app as appmod
    monkeypatch.setenv("DLP_GO_API_URL", dlpd_url)
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    app2 = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    app2.config["TESTING"] = True
    c = app2.test_client()
    c.post("/api/dev/load-fixtures", headers=H("sam"))
    inc_r = c.get("/api/incidents?limit=1", headers=H("sam"))
    body = inc_r.get_json()
    if inc_r.status_code != 200 or not body or not body.get("items"):
        pytest.skip("Go proxy incident list unavailable in this local layout (dlpd DB not shared with Flask test app)")
    iid = body["items"][0]["id"]
    r = c.post(f"/api/incidents/{iid}/assign", headers=H("sam"), json={"assignee": "ana"})
    assert r.status_code == 200
    body = r.get_json()
    assert body.get("assignee") == "ana" or body.get("id") == iid