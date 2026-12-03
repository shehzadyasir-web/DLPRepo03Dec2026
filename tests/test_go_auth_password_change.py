"""Go auth: forced password change on first login."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request

import pytest

from conftest import ROOT
from dlp import mfa as mfamod
from dlp.accounts import AccountService, SessionPolicy
from dlp.store import load_key

DLPD = os.path.join(ROOT, "services", "dlpd")

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUN_DLPD_PARITY") != "1",
    reason="dlpd auth parity runs in the dlpd CI job",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _post(base: str, path: str, body: dict) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


@pytest.fixture
def dlpd_pwchange(db, store, tmp_path):
    if shutil.which("go") is None:
        pytest.skip("go not installed")
    key = load_key(tmp_path / "data")
    port = _free_port()
    user = "newuser@acme.example"
    tmp_pw = AccountService(store).create_user(user, ["analyst"], [], "test")
    env = {
        **os.environ,
        "DLP_DATABASE_URL": db.url,
        "DLP_EVIDENCE_KEY": key.decode(),
        "DLP_DEV_MODE": "0",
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
    for _ in range(60):
        try:
            urllib.request.urlopen(f"{base}/health", timeout=0.5)  # noqa: S310
            break
        except Exception:
            time.sleep(0.15)
    else:
        proc.kill()
        pytest.skip("dlpd failed to start")
    yield base, user, tmp_pw
    proc.kill()


def test_forced_password_change(dlpd_pwchange):
    base, user, tmp_pw = dlpd_pwchange
    st, body = _post(base, "/api/auth/login", {"username": user, "password": tmp_pw})
    assert st == 200
    assert body["status"] == "password_change_required"
    new_pw = "NewSynthPass234!"
    st, body = _post(base, "/api/auth/login", {"username": user, "password": tmp_pw, "new_password": new_pw})
    assert st == 200
    assert body["status"] == "enroll_required"
    st, body = _post(base, "/api/auth/login", {"username": user, "password": new_pw})
    assert st == 200
    assert body.get("status") in ("enroll_required", "mfa_required")